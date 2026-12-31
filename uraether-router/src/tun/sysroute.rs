//! Elevation detection, outbound physical interface discovery, socket binding,
//! and safe Windows route/DNS takeover with automatic restoration on drop.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use uraether_config::TunConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundInterface {
    pub if_index: u32,
    pub gateway: Ipv4Addr,
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use std::ffi::c_void;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;

    #[repr(C)]
    #[derive(Default)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    unsafe {
        let mut token: *mut c_void = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TokenElevation::default();
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            (&mut elev as *mut TokenElevation).cast(),
            std::mem::size_of::<TokenElevation>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.token_is_elevated != 0
    }
}

#[cfg(unix)]
pub fn is_elevated() -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() == 0 }
}

#[cfg(not(any(windows, unix)))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
pub fn detect_default_outbound() -> Result<OutboundInterface, String> {
    #[repr(C)]
    #[derive(Default)]
    struct MibIpForwardRow {
        dw_forward_dest: u32,
        dw_forward_mask: u32,
        dw_forward_policy: u32,
        dw_forward_next_hop: u32,
        dw_forward_if_index: u32,
        dw_forward_type: u32,
        dw_forward_proto: u32,
        dw_forward_age: u32,
        dw_forward_next_hop_as: u32,
        dw_forward_metric1: i32,
        dw_forward_metric2: i32,
        dw_forward_metric3: i32,
        dw_forward_metric4: i32,
        dw_forward_metric5: i32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetBestRoute(
            dw_dest_addr: u32,
            dw_source_addr: u32,
            p_best_route: *mut MibIpForwardRow,
        ) -> u32;
    }

    // 1.1.1.1 in network byte order
    let dest = u32::from_ne_bytes([1, 1, 1, 1]);
    let mut row = MibIpForwardRow::default();
    let status = unsafe { GetBestRoute(dest, 0, &mut row) };
    if status != 0 {
        return Err(format!("GetBestRoute 失败 (错误码 {status})"));
    }
    let gateway = Ipv4Addr::from(row.dw_forward_next_hop.to_ne_bytes());
    Ok(OutboundInterface {
        if_index: row.dw_forward_if_index,
        gateway,
    })
}

#[cfg(not(windows))]
pub fn detect_default_outbound() -> Result<OutboundInterface, String> {
    Err("自动出口网卡探测目前仅支持 Windows".to_string())
}

#[cfg(windows)]
fn bind_socket_to_interface(sock: &socket2::Socket, is_v4: bool, if_index: u32) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;

    const IPPROTO_IP: i32 = 0;
    const IPPROTO_IPV6: i32 = 41;
    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;

    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const i8,
            optlen: i32,
        ) -> i32;
        fn WSAGetLastError() -> i32;
    }

    let raw = sock.as_raw_socket() as usize;
    // Windows requires IP_UNICAST_IF (IPv4) in network byte order (big-endian),
    // while IPV6_UNICAST_IF is in host byte order.
    let (level, optname, val) = if is_v4 {
        (IPPROTO_IP, IP_UNICAST_IF, if_index.to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, if_index)
    };
    let rc = unsafe {
        setsockopt(
            raw,
            level,
            optname,
            (&val as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if rc != 0 {
        let err = unsafe { WSAGetLastError() };
        return Err(std::io::Error::from_raw_os_error(err));
    }
    Ok(())
}

#[cfg(not(windows))]
fn bind_socket_to_interface(_sock: &socket2::Socket, _is_v4: bool, _if_index: u32) -> std::io::Result<()> {
    Ok(())
}

pub async fn connect_tcp_bound(
    addr: SocketAddr,
    if_index: Option<u32>,
) -> std::io::Result<TcpStream> {
    let Some(idx) = if_index else {
        let s = TcpStream::connect(addr).await?;
        let _ = s.set_nodelay(true);
        return Ok(s);
    };

    let domain = match addr.ip() {
        IpAddr::V4(_) => socket2::Domain::IPV4,
        IpAddr::V6(_) => socket2::Domain::IPV6,
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    if addr.is_ipv4() {
        let _ = bind_socket_to_interface(&sock, true, idx);
    } else {
        let _ = bind_socket_to_interface(&sock, false, idx);
    }
    sock.set_nonblocking(true)?;
    let std_stream: std::net::TcpStream = sock.into();
    let tokio_sock = TcpSocket::from_std_stream(std_stream);
    let stream = tokio_sock.connect(addr).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

pub fn bind_udp_bound(is_v4: bool, if_index: Option<u32>) -> std::io::Result<UdpSocket> {
    let domain = if is_v4 {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if let Some(idx) = if_index {
        let _ = bind_socket_to_interface(&sock, is_v4, idx);
    }
    let bind_addr: SocketAddr = if is_v4 {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    sock.bind(&bind_addr.into())?;
    sock.set_nonblocking(true)?;
    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

pub struct RouteGuard {
    #[cfg(windows)]
    added_routes: Vec<(String, String)>, // (dest_ip, mask)
    #[cfg(windows)]
    tun_name: String,
    #[cfg(windows)]
    dns_configured: bool,
}

impl RouteGuard {
    #[cfg(windows)]
    pub fn install(
        tun_name: &str,
        tun_if_index: u32,
        tun_ip: Ipv4Addr,
        outbound: OutboundInterface,
        cfg: &TunConfig,
    ) -> Result<Self, String> {
        let mut guard = Self {
            added_routes: Vec::new(),
            tun_name: tun_name.to_string(),
            dns_configured: false,
        };

        // 1. Configure DNS servers on the TUN adapter.
        let dns_list: Vec<String> = cfg
            .dns
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if let Some((first, rest)) = dns_list.split_first() {
            run_hidden(
                "netsh",
                &[
                    "interface",
                    "ip",
                    "set",
                    "dns",
                    &format!("name={tun_name}"),
                    "static",
                    first,
                    "primary",
                ],
            )?;
            guard.dns_configured = true;
            for (i, dns) in rest.iter().enumerate() {
                let idx_arg = format!("index={}", i + 2);
                let _ = run_hidden(
                    "netsh",
                    &[
                        "interface",
                        "ip",
                        "add",
                        "dns",
                        &format!("name={tun_name}"),
                        dns,
                        &idx_arg,
                    ],
                );
            }
        }

        // 2. Add bypass routes via physical outbound interface for private/multicast + user exclude_routes.
        let gw = outbound.gateway.to_string();
        let out_if = outbound.if_index.to_string();
        let mut bypass_cidrs = vec![
            "10.0.0.0/8".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
            "169.254.0.0/16".to_string(),
            "224.0.0.0/4".to_string(),
        ];
        for r in &cfg.exclude_routes {
            let trimmed = r.trim();
            if !trimmed.is_empty() {
                bypass_cidrs.push(trimmed.to_string());
            }
        }

        for cidr in bypass_cidrs {
            if let Ok(ipnet::IpNet::V4(v4net)) = cidr.parse::<ipnet::IpNet>() {
                let dest = v4net.network().to_string();
                let mask = v4net.netmask().to_string();
                if run_hidden(
                    "route",
                    &["add", &dest, "mask", &mask, &gw, "if", &out_if],
                )
                .is_ok()
                {
                    guard.added_routes.push((dest, mask));
                }
            }
        }

        // 3. Split default route via TUN adapter (0.0.0.0/1 + 128.0.0.0/1).
        // Leaves the original 0.0.0.0/0 untouched for clean rollback.
        let tun_ip_str = tun_ip.to_string();
        let tun_if_str = tun_if_index.to_string();
        run_hidden(
            "route",
            &[
                "add",
                "0.0.0.0",
                "mask",
                "128.0.0.0",
                &tun_ip_str,
                "metric",
                "5",
                "if",
                &tun_if_str,
            ],
        )?;
        guard
            .added_routes
            .push(("0.0.0.0".to_string(), "128.0.0.0".to_string()));

        run_hidden(
            "route",
            &[
                "add",
                "128.0.0.0",
                "mask",
                "128.0.0.0",
                &tun_ip_str,
                "metric",
                "5",
                "if",
                &tun_if_str,
            ],
        )?;
        guard
            .added_routes
            .push(("128.0.0.0".to_string(), "128.0.0.0".to_string()));

        let _ = run_hidden("ipconfig", &["/flushdns"]);
        Ok(guard)
    }

    #[cfg(not(windows))]
    pub fn install(
        _tun_name: &str,
        _tun_if_index: u32,
        _tun_ip: Ipv4Addr,
        _outbound: OutboundInterface,
        _cfg: &TunConfig,
    ) -> Result<Self, String> {
        Ok(Self {})
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            for (dest, mask) in self.added_routes.drain(..).rev() {
                let _ = run_hidden("route", &["delete", &dest, "mask", &mask]);
            }
            if self.dns_configured {
                let _ = run_hidden(
                    "netsh",
                    &[
                        "interface",
                        "ip",
                        "set",
                        "dns",
                        &format!("name={}", self.tun_name),
                        "dhcp",
                    ],
                );
            }
            let _ = run_hidden("ipconfig", &["/flushdns"]);
        }
    }
}

#[cfg(windows)]
fn run_hidden(program: &str, args: &[&str]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("执行 {program} 失败: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "{program} {} 失败: {detail}",
            args.join(" ")
        ));
    }
    Ok(())
}

pub fn flush_dns_cache() {
    #[cfg(windows)]
    {
        let _ = run_hidden("ipconfig", &["/flushdns"]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevation_check_does_not_panic() {
        let _ = is_elevated();
    }

    #[cfg(windows)]
    #[test]
    fn detect_default_outbound_returns_valid_index() {
        if let Ok(outbound) = detect_default_outbound() {
            assert!(outbound.if_index > 0);
        }
    }
}
