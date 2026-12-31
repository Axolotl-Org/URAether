//! Pure-Rust TUN virtual adapter mode backed by `tun-rs` (embedded Wintun on Windows)
//! and `netstack-smoltcp` userspace TCP/IP stack.

pub mod dns;
pub mod pid_lookup;
pub mod sysroute;

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use ipnet::{Ipv4Net, Ipv6Net};
use netstack_smoltcp::StackBuilder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tun_rs::{AsyncDevice, DeviceBuilder};
use uraether_config::{RouteHost, RouteTarget, TunConfig};

use crate::router::relay_counted_io;
use crate::sniff;
use crate::supervisor::Supervisor;
use crate::upstream::UdpRelay;

pub use sysroute::is_elevated;

const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SNIFF_TIMEOUT: Duration = Duration::from_millis(400);
const UDP_SESSION_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct TunStatus {
    pub active: bool,
    pub name: Option<String>,
    pub address: Option<String>,
    pub mtu: Option<u16>,
    pub error: Option<String>,
}

pub struct TunHandle {
    _device: Arc<AsyncDevice>,
    route_guard: Option<sysroute::RouteGuard>,
    tasks: Vec<JoinHandle<()>>,
    sup: Arc<Supervisor>,
}

impl TunHandle {
    pub fn stop(&mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
        // Drop route guard before device so system routes are cleanly restored.
        drop(self.route_guard.take());
        *self.sup.outbound_if_index.write().unwrap() = None;
        self.sup.dns_cache.clear();
        self.sup.tun_active.store(false, Ordering::Relaxed);
        self.sup
            .logs
            .push("info", "tun", "TUN 虚拟网卡已关闭，系统路由已恢复");
    }
}

impl Drop for TunHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn compute_peer_ipv4(net: Ipv4Net) -> Ipv4Addr {
    let addr = net.addr();
    let octets = addr.octets();
    let last = if octets[3] < 254 { octets[3] + 1 } else { octets[3].saturating_sub(1) };
    Ipv4Addr::new(octets[0], octets[1], octets[2], last)
}

pub async fn start_tun(cfg: TunConfig, sup: Arc<Supervisor>) -> Result<TunHandle, String> {
    if !is_elevated() {
        return Err("开启 TUN 模式需要管理员权限，请以管理员身份运行 URAether".to_string());
    }

    let ipv4_net: Ipv4Net = cfg
        .address
        .trim()
        .parse()
        .map_err(|_| format!("无效的 tun.address '{}'", cfg.address))?;
    let ipv6_net: Option<Ipv6Net> = match cfg
        .address_v6
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(raw.parse().map_err(|_| format!("无效的 tun.address_v6 '{raw}'"))?),
        None => None,
    };

    // Discover the physical outbound interface BEFORE altering system routes.
    let outbound = sysroute::detect_default_outbound()?;
    *sup.outbound_if_index.write().unwrap() = Some(outbound.if_index);
    sup.logs.push(
        "info",
        "tun",
        format!(
            "检测到物理默认出口: if_index={}, gateway={}",
            outbound.if_index, outbound.gateway
        ),
    );

    let mut builder = DeviceBuilder::new()
        .name(&cfg.name)
        .mtu(cfg.mtu)
        .ipv4(ipv4_net.addr(), ipv4_net.prefix_len(), None);
    if let Some(v6) = ipv6_net {
        builder = builder.ipv6(v6.addr(), v6.prefix_len());
    }
    #[cfg(windows)]
    {
        let custom_dll = cfg
            .wintun_dll
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && std::path::Path::new(s).is_file())
            .map(ToString::to_string);
        builder = builder.with(|b| {
            b.metric(5).ring_capacity(0x40_0000);
            if let Some(dll) = &custom_dll {
                b.wintun_file(dll.clone());
            }
        });
    }

    let device = match builder.build_async() {
        Ok(d) => Arc::new(d),
        Err(e) => {
            *sup.outbound_if_index.write().unwrap() = None;
            return Err(format!("创建 TUN 虚拟网卡 '{}' 失败: {e}", cfg.name));
        }
    };

    let dev_name = device.name().unwrap_or_else(|_| cfg.name.clone());
    #[cfg(windows)]
    let tun_if_index = device
        .if_index()
        .map_err(|e| format!("获取 TUN 接口索引失败: {e}"))?;
    #[cfg(not(windows))]
    let tun_if_index = 0u32;

    let route_guard = if cfg.auto_route {
        let peer_ip = compute_peer_ipv4(ipv4_net);
        match sysroute::RouteGuard::install(&dev_name, tun_if_index, peer_ip, outbound, &cfg) {
            Ok(g) => Some(g),
            Err(e) => {
                *sup.outbound_if_index.write().unwrap() = None;
                return Err(format!("配置 TUN 系统路由失败: {e}"));
            }
        }
    } else {
        None
    };

    let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(true)
        .mtu(cfg.mtu as usize)
        .build()
        .map_err(|e| format!("初始化用户态协议栈失败: {e}"))?;

    let (mut stack_sink, mut stack_stream) = stack.split();
    let dns_cache = Arc::clone(&sup.dns_cache);
    let mut tasks = Vec::new();

    if let Some(r) = runner {
        tasks.push(tokio::spawn(async move {
            let _ = r.await;
        }));
    }

    // TUN -> Stack pump
    {
        let dev = Arc::clone(&device);
        let mtu = (cfg.mtu as usize).max(2048);
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; mtu + 128];
            loop {
                match dev.recv(&mut buf).await {
                    Ok(n) if n > 0 => {
                        if stack_sink.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        }));
    }

    // Stack -> TUN pump
    {
        let dev = Arc::clone(&device);
        tasks.push(tokio::spawn(async move {
            while let Some(pkt) = stack_stream.next().await {
                if let Ok(bytes) = pkt {
                    if !bytes.is_empty() && dev.send(&bytes).await.is_err() {
                        break;
                    }
                }
            }
        }));
    }

    // TCP accept loop
    if let Some(mut listener) = tcp_listener {
        let sup_tcp = Arc::clone(&sup);
        let cache_tcp = Arc::clone(&dns_cache);
        tasks.push(tokio::spawn(async move {
            while let Some((stream, src_addr, dst_addr)) = listener.next().await {
                let s = Arc::clone(&sup_tcp);
                let c = Arc::clone(&cache_tcp);
                tokio::spawn(async move {
                    handle_tun_tcp(stream, src_addr, dst_addr, s, c).await;
                });
            }
        }));
    }

    // UDP forwarding loop
    if let Some(udp) = udp_socket {
        let sup_udp = Arc::clone(&sup);
        let cache_udp = Arc::clone(&dns_cache);
        let dns_hijack = cfg.dns_hijack;
        tasks.push(tokio::spawn(async move {
            run_tun_udp_loop(udp, sup_udp, cache_udp, dns_hijack).await;
        }));
    }

    sup.tun_active.store(true, Ordering::Relaxed);
    *sup.tun_name.write().unwrap() = Some(dev_name.clone());
    *sup.tun_address.write().unwrap() = Some(cfg.address.clone());
    *sup.tun_error.write().unwrap() = None;
    sup.logs.push(
        "info",
        "tun",
        format!(
            "TUN 虚拟网卡已启动: {dev_name} ({}, MTU={}, auto_route={}, dns_hijack={})",
            cfg.address, cfg.mtu, cfg.auto_route, cfg.dns_hijack
        ),
    );

    Ok(TunHandle {
        _device: device,
        route_guard,
        tasks,
        sup,
    })
}

async fn handle_tun_tcp(
    mut stream: netstack_smoltcp::TcpStream,
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    sup: Arc<Supervisor>,
    dns_cache: Arc<dns::DnsCache>,
) {
    let outbound_if = sup.outbound_if_index();

    // Anti-loop PID bypass: any traffic from URAether itself or managed child cores goes straight out.
    if let Some(pid) = pid_lookup::lookup_tcp_pid(src_addr) {
        if sup.is_managed_pid(pid) {
            if let Ok(Ok(remote)) = tokio::time::timeout(
                DIRECT_CONNECT_TIMEOUT,
                sysroute::connect_tcp_bound(dst_addr, outbound_if),
            )
            .await
            {
                relay_counted_io(stream, remote, sup, None, false).await;
            }
            return;
        }
    }

    let cached_domain = dns_cache.lookup(dst_addr.ip());
    let mut head = Vec::new();
    let mut sniffed: Option<String> = None;

    let should_sniff = sup.config.read().unwrap().sniff
        && sup.route_table.read().unwrap().has_domain_rules()
        && !matches!(dst_addr.port(), 21 | 22 | 25 | 110 | 143 | 3306 | 5432);

    if should_sniff {
        let mut buf = vec![0u8; sniff::PEEK_BUDGET];
        match tokio::time::timeout(SNIFF_TIMEOUT, stream.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return,
            Ok(Ok(n)) => {
                buf.truncate(n);
                sniffed = sniff::hostname(&buf);
                head = buf;
            }
            Err(_) => {}
        }
    }

    let domain_hint = sniffed.or(cached_domain);
    let display_host = domain_hint
        .clone()
        .unwrap_or_else(|| dst_addr.ip().to_string());
    let decision = sup.route_table.read().unwrap().decide_with_sniff(
        RouteHost::Ip(dst_addr.ip()),
        domain_hint.as_deref(),
        dst_addr.port(),
    );

    match &decision.target {
        RouteTarget::Reject => {
            sup.record_connection(
                "tun-tcp",
                &display_host,
                dst_addr.port(),
                Some(dst_addr.ip()),
                "REJECT",
                &decision,
                None,
            );
        }
        RouteTarget::Direct => {
            sup.record_connection(
                "tun-tcp",
                &display_host,
                dst_addr.port(),
                Some(dst_addr.ip()),
                "DIRECT",
                &decision,
                None,
            );
            let mut remote = match tokio::time::timeout(
                DIRECT_CONNECT_TIMEOUT,
                sysroute::connect_tcp_bound(dst_addr, outbound_if),
            )
            .await
            {
                Ok(Ok(s)) => s,
                _ => return,
            };
            if !head.is_empty() && remote.write_all(&head).await.is_err() {
                return;
            }
            relay_counted_io(stream, remote, sup, None, true).await;
        }
        RouteTarget::Core(name) => {
            let Some(backend) = sup.resolve_target(name) else {
                sup.record_connection(
                    "tun-tcp",
                    &display_host,
                    dst_addr.port(),
                    Some(dst_addr.ip()),
                    &format!("UNAVAILABLE({name})"),
                    &decision,
                    None,
                );
                return;
            };
            sup.record_connection(
                "tun-tcp",
                &display_host,
                dst_addr.port(),
                Some(dst_addr.ip()),
                &backend.name,
                &decision,
                Some(backend.name.as_str()),
            );
            let mut remote = match backend
                .upstream
                .connect_host(&display_host, dst_addr.port())
                .await
            {
                Ok(s) => s,
                Err(err) => {
                    sup.logs.push(
                        "warn",
                        &backend.name,
                        format!("TUN 连接 {display_host}:{} 失败: {err}", dst_addr.port()),
                    );
                    return;
                }
            };
            if !head.is_empty() && remote.write_all(&head).await.is_err() {
                return;
            }
            relay_counted_io(stream, remote, sup, Some(backend.metrics), true).await;
        }
    }
}

enum UdpBackend {
    Direct(Arc<tokio::net::UdpSocket>),
    Proxy(Arc<UdpRelay>),
}

struct UdpSession {
    backend: UdpBackend,
    last_used: Instant,
    task: JoinHandle<()>,
}

async fn run_tun_udp_loop(
    udp: netstack_smoltcp::UdpSocket,
    sup: Arc<Supervisor>,
    dns_cache: Arc<dns::DnsCache>,
    dns_hijack: bool,
) {
    let (mut udp_read, mut udp_write) = udp.split();
    let (reply_tx, mut reply_rx) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(1024);

    // Writer task: forward UDP replies back into the TUN userspace stack.
    // Note: netstack-smoltcp WriteHalf expects (payload, src=remote, dst=client).
    let writer_task = tokio::spawn(async move {
        while let Some((payload, remote, client)) = reply_rx.recv().await {
            if udp_write.send((payload, remote, client)).await.is_err() {
                break;
            }
        }
    });

    let mut sessions: HashMap<(SocketAddr, String), UdpSession> = HashMap::new();
    let mut last_gc = Instant::now();
    let mut route_gen = sup.subscribe_route_gen();

    loop {
        let next_pkt = tokio::select! {
            res = route_gen.changed() => {
                if res.is_err() {
                    break;
                }
                for (_, s) in sessions.drain() {
                    s.task.abort();
                }
                continue;
            }
            pkt = udp_read.next() => pkt,
        };
        let Some((payload, client_addr, dst_addr)) = next_pkt else {
            break;
        };
        if last_gc.elapsed() >= Duration::from_secs(15) {
            let now = Instant::now();
            sessions.retain(|_, s| {
                if now.duration_since(s.last_used) > UDP_SESSION_TTL {
                    s.task.abort();
                    false
                } else {
                    true
                }
            });
            last_gc = now;
        }

        let outbound_if = sup.outbound_if_index();

        // PID bypass for managed processes (including DNS queries from our cores).
        let is_managed = pid_lookup::lookup_udp_pid(client_addr)
            .is_some_and(|pid| sup.is_managed_pid(pid));

        // DNS hijack for non-managed apps.
        if !is_managed && dns_hijack && dst_addr.port() == 53 {
            let s = Arc::clone(&sup);
            let c = Arc::clone(&dns_cache);
            let tx = reply_tx.clone();
            tokio::spawn(async move {
                if let Some(resp) = dns::handle_dns_query(&payload, dst_addr, &s, &c).await {
                    let _ = tx.send((resp, dst_addr, client_addr)).await;
                }
            });
            continue;
        }

        let mut udp_decision: Option<uraether_config::RouteDecision> = None;
        let mut udp_display_host: Option<String> = None;
        let target_key = if is_managed {
            "DIRECT".to_string()
        } else {
            let hint = dns_cache.lookup(dst_addr.ip());
            let display_host = hint
                .clone()
                .unwrap_or_else(|| dst_addr.ip().to_string());
            let decision = sup.route_table.read().unwrap().decide_with_sniff(
                RouteHost::Ip(dst_addr.ip()),
                hint.as_deref(),
                dst_addr.port(),
            );
            let key = match &decision.target {
                RouteTarget::Reject => {
                    sup.record_connection(
                        "tun-udp",
                        &display_host,
                        dst_addr.port(),
                        Some(dst_addr.ip()),
                        "REJECT",
                        &decision,
                        None,
                    );
                    continue;
                }
                RouteTarget::Direct => "DIRECT".to_string(),
                RouteTarget::Core(name) => match sup.resolve_target(name) {
                    Some(b) => b.name,
                    None => continue,
                },
            };
            udp_display_host = Some(display_host);
            udp_decision = Some(decision);
            key
        };

        let session_key = (client_addr, target_key.clone());
        if let Some(existing) = sessions.get_mut(&session_key) {
            existing.last_used = Instant::now();
            match &existing.backend {
                UdpBackend::Direct(sock) => {
                    let _ = sock.send_to(&payload, dst_addr).await;
                }
                UdpBackend::Proxy(relay) => {
                    let _ = relay.send_to(&payload, dst_addr).await;
                }
            }
            continue;
        }

        if let (Some(ref display_host), Some(ref decision)) = (&udp_display_host, &udp_decision) {
            sup.record_connection(
                "tun-udp",
                display_host,
                dst_addr.port(),
                Some(dst_addr.ip()),
                &target_key,
                decision,
                if target_key == "DIRECT" {
                    None
                } else {
                    Some(target_key.as_str())
                },
            );
        }

        if target_key == "DIRECT" {
            let Ok(sock) = sysroute::bind_udp_bound(dst_addr.is_ipv4(), outbound_if) else {
                continue;
            };
            let sock = Arc::new(sock);
            let _ = sock.send_to(&payload, dst_addr).await;
            let sock_r = Arc::clone(&sock);
            let tx = reply_tx.clone();
            let task = tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    match tokio::time::timeout(UDP_SESSION_TTL, sock_r.recv_from(&mut buf)).await {
                        Ok(Ok((n, remote))) => {
                            if tx
                                .send((buf[..n].to_vec(), remote, client_addr))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            });
            sessions.insert(
                session_key,
                UdpSession {
                    backend: UdpBackend::Direct(sock),
                    last_used: Instant::now(),
                    task,
                },
            );
        } else if let Some(backend) = sup.resolve_target(&target_key) {
            let Ok(relay) = backend.upstream.associate().await else {
                continue;
            };
            let relay = Arc::new(relay);
            let _ = relay.send_to(&payload, dst_addr).await;
            let relay_r = Arc::clone(&relay);
            let tx = reply_tx.clone();
            let task = tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    match tokio::time::timeout(UDP_SESSION_TTL, relay_r.recv_from(&mut buf)).await {
                        Ok(Ok((n, remote))) => {
                            if tx
                                .send((buf[..n].to_vec(), remote, client_addr))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            });
            sessions.insert(
                session_key,
                UdpSession {
                    backend: UdpBackend::Proxy(relay),
                    last_used: Instant::now(),
                    task,
                },
            );
        }
    }

    for (_, s) in sessions {
        s.task.abort();
    }
    writer_task.abort();
}
