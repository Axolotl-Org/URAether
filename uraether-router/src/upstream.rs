//! Pure-Rust upstream proxy client supporting SOCKS5 (TCP + UDP) and HTTP CONNECT.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

pub const VER: u8 = 0x05;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;
pub const ATYP_V4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_V6: u8 = 0x04;
pub const REP_OK: u8 = 0x00;

const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_REJECTED: u8 = 0xff;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Socks5,
    Http,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub password: Option<String>,
}

impl Upstream {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        let (scheme, rest) = match raw.split_once("://") {
            Some((s, r)) => (s.to_ascii_lowercase(), r),
            None => ("socks5".to_string(), raw),
        };
        let kind = match scheme.as_str() {
            "socks5" | "socks5h" | "socks" => Kind::Socks5,
            "http" | "https" => Kind::Http,
            other => return Err(format!("不支持的代理协议 '{other}'")),
        };
        let (creds, endpoint) = match rest.rsplit_once('@') {
            Some((c, e)) => (Some(c), e),
            None => (None, rest),
        };
        let endpoint = endpoint.trim_end_matches('/');
        let (host, port) = split_endpoint(endpoint)?;
        let (user, password) = match creds {
            Some(pair) => match pair.split_once(':') {
                Some((u, p)) => (Some(percent_decode(u)), Some(percent_decode(p))),
                None => (Some(percent_decode(pair)), None),
            },
            None => (None, None),
        };
        Ok(Self {
            kind,
            host,
            port,
            user,
            password,
        })
    }

    pub fn endpoint(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn url(&self) -> String {
        let scheme = match self.kind {
            Kind::Socks5 => "socks5h",
            Kind::Http => "http",
        };
        format!("{scheme}://{}", self.endpoint())
    }

    pub async fn connect_host(&self, host: &str, port: u16) -> Result<TcpStream, String> {
        let attempt = async {
            let mut stream = TcpStream::connect((self.host.as_str(), self.port))
                .await
                .map_err(|e| format!("连接代理 {} 失败: {e}", self.endpoint()))?;
            let _ = stream.set_nodelay(true);

            match self.kind {
                Kind::Socks5 => {
                    self.socks_greet(&mut stream).await?;
                    let req = if let Ok(ip) = host.parse::<IpAddr>() {
                        encode_addr_request(CMD_CONNECT, SocketAddr::new(ip, port))
                    } else {
                        encode_domain_request(CMD_CONNECT, host, port)?
                    };
                    stream.write_all(&req).await.map_err(|e| e.to_string())?;
                    read_socks_reply(&mut stream).await?;
                }
                Kind::Http => {
                    let authority = if host.contains(':') && !host.starts_with('[') {
                        format!("[{host}]:{port}")
                    } else {
                        format!("{host}:{port}")
                    };
                    self.http_connect(&mut stream, &authority).await?;
                }
            }
            Ok(stream)
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, attempt)
            .await
            .map_err(|_| format!("连接代理 {} 超时", self.endpoint()))?
    }

    pub async fn associate(&self) -> Result<UdpRelay, String> {
        if self.kind != Kind::Socks5 {
            return Err("仅 SOCKS5 代理支持 UDP 转发".to_string());
        }
        let attempt = async {
            let mut control = TcpStream::connect((self.host.as_str(), self.port))
                .await
                .map_err(|e| format!("连接代理 {} 失败: {e}", self.endpoint()))?;
            let _ = control.set_nodelay(true);
            self.socks_greet(&mut control).await?;

            let req = encode_addr_request(
                CMD_UDP_ASSOCIATE,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            );
            control.write_all(&req).await.map_err(|e| e.to_string())?;
            let bound = read_socks_reply(&mut control).await?;
            let relay_ip = if bound.ip().is_unspecified() {
                control.peer_addr().map_err(|e| e.to_string())?.ip()
            } else {
                bound.ip()
            };
            let relay = SocketAddr::new(relay_ip, bound.port());
            let local = if relay.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = UdpSocket::bind(local).await.map_err(|e| e.to_string())?;
            socket.connect(relay).await.map_err(|e| e.to_string())?;
            Ok(UdpRelay {
                socket,
                _control: control,
            })
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, attempt)
            .await
            .map_err(|_| format!("SOCKS5 UDP ASSOCIATE 超时 ({})", self.endpoint()))?
    }

    async fn socks_greet(&self, stream: &mut TcpStream) -> Result<(), String> {
        let wants_auth = self.user.is_some();
        let greeting = if wants_auth {
            vec![VER, 1, AUTH_USERPASS]
        } else {
            vec![VER, 1, AUTH_NONE]
        };
        stream
            .write_all(&greeting)
            .await
            .map_err(|e| e.to_string())?;
        let mut answer = [0u8; 2];
        stream
            .read_exact(&mut answer)
            .await
            .map_err(|e| e.to_string())?;
        if answer[0] != VER {
            return Err("上游代理未返回 SOCKS5 协议".to_string());
        }
        match answer[1] {
            AUTH_NONE if wants_auth => Err("上游代理跳过了认证".to_string()),
            AUTH_NONE => Ok(()),
            AUTH_USERPASS => {
                let u = self.user.as_deref().unwrap_or_default().as_bytes();
                let p = self.password.as_deref().unwrap_or_default().as_bytes();
                if u.len() > 255 || p.len() > 255 {
                    return Err("SOCKS5 凭据过长".to_string());
                }
                let mut msg = Vec::with_capacity(3 + u.len() + p.len());
                msg.push(0x01);
                msg.push(u.len() as u8);
                msg.extend_from_slice(u);
                msg.push(p.len() as u8);
                msg.extend_from_slice(p);
                stream.write_all(&msg).await.map_err(|e| e.to_string())?;
                let mut rep = [0u8; 2];
                stream
                    .read_exact(&mut rep)
                    .await
                    .map_err(|e| e.to_string())?;
                if rep[0] != 0x01 || rep[1] != 0x00 {
                    return Err("SOCKS5 认证被拒绝".to_string());
                }
                Ok(())
            }
            AUTH_REJECTED => Err("上游代理拒绝了认证方式".to_string()),
            other => Err(format!("上游代理返回未知认证方式 {other}")),
        }
    }

    async fn http_connect(&self, stream: &mut TcpStream, authority: &str) -> Result<(), String> {
        let mut req = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
        );
        if let Some(u) = &self.user {
            let p = self.password.as_deref().unwrap_or_default();
            let token = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
            req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;

        let mut head = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        loop {
            if head.len() > 8192 {
                return Err("HTTP 代理响应头过大".to_string());
            }
            if stream.read(&mut byte).await.map_err(|e| e.to_string())? == 0 {
                return Err("HTTP 代理提前关闭连接".to_string());
            }
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let line = String::from_utf8_lossy(&head);
        let status = line
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| "HTTP 代理响应格式无效".to_string())?;
        if !(200..300).contains(&status) {
            return Err(format!("HTTP 代理拒绝 CONNECT: {status}"));
        }
        Ok(())
    }
}

pub struct UdpRelay {
    socket: UdpSocket,
    _control: TcpStream,
}

impl UdpRelay {
    pub async fn send_to(&self, payload: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        let mut buf = vec![0x00, 0x00, 0x00];
        match target.ip() {
            IpAddr::V4(v4) => {
                buf.push(ATYP_V4);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.push(ATYP_V6);
                buf.extend_from_slice(&v6.octets());
            }
        }
        buf.extend_from_slice(&target.port().to_be_bytes());
        buf.extend_from_slice(payload);
        self.socket.send(&buf).await?;
        Ok(payload.len())
    }

    pub async fn recv_from(&self, out: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let mut framed = vec![0u8; out.len().max(2048) + 512];
        let n = self.socket.recv(&mut framed).await?;
        let (addr, offset) = decode_udp_header(&framed[..n]).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed udp header")
        })?;
        let payload = &framed[offset..n];
        let copied = payload.len().min(out.len());
        out[..copied].copy_from_slice(&payload[..copied]);
        Ok((copied, addr))
    }
}

pub async fn socks_answers(addr: SocketAddr, timeout: Duration) -> bool {
    let check = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        s.write_all(&[VER, 0x01, AUTH_NONE]).await.ok()?;
        let mut rep = [0u8; 2];
        s.read_exact(&mut rep).await.ok()?;
        Some(rep[0] == VER && (rep[1] == AUTH_NONE || rep[1] == AUTH_USERPASS))
    };
    tokio::time::timeout(timeout, check)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

fn encode_addr_request(cmd: u8, addr: SocketAddr) -> Vec<u8> {
    let mut buf = vec![VER, cmd, 0x00];
    match addr.ip() {
        IpAddr::V4(v4) => {
            buf.push(ATYP_V4);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.push(ATYP_V6);
            buf.extend_from_slice(&v6.octets());
        }
    }
    buf.extend_from_slice(&addr.port().to_be_bytes());
    buf
}

fn encode_domain_request(cmd: u8, domain: &str, port: u16) -> Result<Vec<u8>, String> {
    let bytes = domain.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(format!("无效域名长度: '{domain}'"));
    }
    let mut buf = Vec::with_capacity(7 + bytes.len());
    buf.push(VER);
    buf.push(cmd);
    buf.push(0x00);
    buf.push(ATYP_DOMAIN);
    buf.push(bytes.len() as u8);
    buf.extend_from_slice(bytes);
    buf.extend_from_slice(&port.to_be_bytes());
    Ok(buf)
}

async fn read_socks_reply(stream: &mut TcpStream) -> Result<SocketAddr, String> {
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| e.to_string())?;
    if head[0] != VER {
        return Err("SOCKS5 响应版本错误".to_string());
    }
    if head[1] != REP_OK {
        return Err(format!("SOCKS5 请求被拒绝 (code={})", head[1]));
    }
    let ip = match head[3] {
        ATYP_V4 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        ATYP_V6 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await.map_err(|e| e.to_string())?;
            IpAddr::V6(Ipv6Addr::from(b))
        }
        ATYP_DOMAIN => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            let mut d = vec![0u8; l[0] as usize];
            stream.read_exact(&mut d).await.map_err(|e| e.to_string())?;
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
        other => return Err(format!("未知 SOCKS5 地址类型 {other}")),
    };
    let mut p = [0u8; 2];
    stream.read_exact(&mut p).await.map_err(|e| e.to_string())?;
    Ok(SocketAddr::new(ip, u16::from_be_bytes(p)))
}

fn decode_udp_header(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    if buf.len() < 4 || buf[2] != 0 {
        return None;
    }
    let mut pos = 4;
    let ip = match buf[3] {
        ATYP_V4 => {
            if buf.len() < pos + 4 {
                return None;
            }
            let v = Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
            pos += 4;
            IpAddr::V4(v)
        }
        ATYP_V6 => {
            if buf.len() < pos + 16 {
                return None;
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[pos..pos + 16]);
            pos += 16;
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    if buf.len() < pos + 2 {
        return None;
    }
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    Some((SocketAddr::new(ip, port), pos))
}

fn split_endpoint(ep: &str) -> Result<(String, u16), String> {
    if let Some(rest) = ep.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("无效 IPv6 地址 '{ep}'"))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| format!("缺少端口 '{ep}'"))?
            .parse::<u16>()
            .map_err(|_| format!("无效端口 '{ep}'"))?;
        return Ok((host.to_string(), port));
    }
    let (host, port_str) = ep
        .rsplit_once(':')
        .ok_or_else(|| format!("代理地址缺少端口 '{ep}'"))?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("无效端口 '{ep}'"))?;
    Ok((host.to_string(), port))
}

pub fn percent_decode(input: &str) -> String {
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
