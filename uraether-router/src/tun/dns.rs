//! Lightweight pure-Rust DNS packet parsing, hijack routing, and TTL IP->Domain cache.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uraether_config::{RouteHost, RouteTarget};

use crate::supervisor::Supervisor;
use crate::tun::sysroute::bind_udp_bound;

const DNS_HEADER_LEN: usize = 12;
const CACHE_MAX_ENTRIES: usize = 4096;
const DEFAULT_TTL_SECS: u64 = 300;
const DIRECT_DNS_TIMEOUT: Duration = Duration::from_secs(3);
const PROXY_DNS_TIMEOUT: Duration = Duration::from_secs(4);

pub struct DnsCache {
    map: RwLock<HashMap<IpAddr, (String, Instant)>>,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsCache {
    pub fn new() -> Self {
        Self {
            map: RwLock::new(HashMap::new()),
        }
    }

    pub fn insert(&self, ip: IpAddr, domain: String, ttl_secs: u32) {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return;
        }
        let secs = if ttl_secs == 0 {
            DEFAULT_TTL_SECS
        } else {
            u64::from(ttl_secs).clamp(10, 3600)
        };
        let expires = Instant::now() + Duration::from_secs(secs);
        let mut map = self.map.write().unwrap_or_else(|p| p.into_inner());
        if map.len() >= CACHE_MAX_ENTRIES {
            let now = Instant::now();
            map.retain(|_, (_, exp)| *exp > now);
            if map.len() >= CACHE_MAX_ENTRIES {
                if let Some(first_key) = map.keys().next().copied() {
                    map.remove(&first_key);
                }
            }
        }
        map.insert(ip, (domain, expires));
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let now = Instant::now();
        let map = self.map.read().unwrap_or_else(|p| p.into_inner());
        map.get(&ip)
            .and_then(|(domain, exp)| if *exp > now { Some(domain.clone()) } else { None })
    }

    pub fn clear(&self) {
        let mut map = self.map.write().unwrap_or_else(|p| p.into_inner());
        map.clear();
    }
}

/// Skip a DNS wire-format name (handling compression pointers `0xC0`).
/// Returns the byte offset immediately after the name field.
fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumped = false;
    let mut end_offset = 0usize;
    for _ in 0..128 {
        let len = *pkt.get(offset)?;
        if len == 0 {
            if !jumped {
                return Some(offset + 1);
            }
            return Some(end_offset);
        }
        if (len & 0xC0) == 0xC0 {
            let b2 = *pkt.get(offset + 1)?;
            let ptr = (((len & 0x3F) as usize) << 8) | (b2 as usize);
            if ptr >= pkt.len() {
                return None;
            }
            if !jumped {
                end_offset = offset + 2;
                jumped = true;
            }
            offset = ptr;
        } else if (len & 0xC0) == 0 {
            let next = offset.checked_add(1 + len as usize)?;
            if next > pkt.len() {
                return None;
            }
            offset = next;
        } else {
            return None;
        }
    }
    None
}

/// Parse the first Question's domain name from a DNS query packet.
pub fn parse_query_domain(pkt: &[u8]) -> Option<String> {
    if pkt.len() < DNS_HEADER_LEN {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut offset = DNS_HEADER_LEN;
    let mut labels = Vec::new();
    for _ in 0..128 {
        let len = *pkt.get(offset)? as usize;
        offset += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || offset + len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[offset..offset + len]).ok()?;
        labels.push(label);
        offset += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join(".").to_ascii_lowercase())
    }
}

/// Build a DNS REFUSED (RCODE=5) response packet for a blocked query.
pub fn build_refused_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < DNS_HEADER_LEN {
        return None;
    }
    let mut resp = query.to_vec();
    // QR=1 (response), preserve OPCODE & RD
    resp[2] = (query[2] & 0x79) | 0x80;
    // RA=1, RCODE=5 (REFUSED)
    resp[3] = 0x85;
    // Zero ANCOUNT, NSCOUNT, ARCOUNT
    resp[6..12].fill(0);
    // Keep only the first question section if present.
    if let Some(q_end) = skip_dns_name(query, DNS_HEADER_LEN).and_then(|p| p.checked_add(4)) {
        if q_end <= resp.len() {
            resp.truncate(q_end);
        }
    }
    Some(resp)
}

/// Parse A and AAAA answer records `(ip, ttl)` from a DNS response packet.
pub fn parse_response_ips(pkt: &[u8]) -> Vec<(IpAddr, u32)> {
    let mut out = Vec::new();
    if pkt.len() < DNS_HEADER_LEN {
        return out;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut offset = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(pkt, offset).and_then(|p| p.checked_add(4)) else {
            return out;
        };
        if next > pkt.len() {
            return out;
        }
        offset = next;
    }

    for _ in 0..ancount {
        let Some(name_end) = skip_dns_name(pkt, offset) else {
            return out;
        };
        if name_end + 10 > pkt.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([pkt[name_end], pkt[name_end + 1]]);
        let rclass = u16::from_be_bytes([pkt[name_end + 2], pkt[name_end + 3]]);
        let ttl = u32::from_be_bytes([
            pkt[name_end + 4],
            pkt[name_end + 5],
            pkt[name_end + 6],
            pkt[name_end + 7],
        ]);
        let rdlength = u16::from_be_bytes([pkt[name_end + 8], pkt[name_end + 9]]) as usize;
        let rdata_start = name_end + 10;
        let rdata_end = rdata_start + rdlength;
        if rdata_end > pkt.len() {
            return out;
        }
        if rclass == 1 {
            if rtype == 1 && rdlength == 4 {
                let ip = Ipv4Addr::new(
                    pkt[rdata_start],
                    pkt[rdata_start + 1],
                    pkt[rdata_start + 2],
                    pkt[rdata_start + 3],
                );
                out.push((IpAddr::V4(ip), ttl));
            } else if rtype == 28 && rdlength == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&pkt[rdata_start..rdata_end]);
                out.push((IpAddr::V6(Ipv6Addr::from(b)), ttl));
            }
        }
        offset = rdata_end;
    }
    out
}

async fn query_direct_udp(query: &[u8], dst_addr: SocketAddr, if_index: Option<u32>) -> Option<Vec<u8>> {
    let sock = bind_udp_bound(dst_addr.is_ipv4(), if_index).ok()?;
    let mut buf = vec![0u8; 4096];
    let attempt = async {
        sock.send_to(query, dst_addr).await.ok()?;
        let (n, _) = sock.recv_from(&mut buf).await.ok()?;
        buf.truncate(n);
        Some(buf)
    };
    tokio::time::timeout(DIRECT_DNS_TIMEOUT, attempt)
        .await
        .ok()
        .flatten()
}

async fn query_upstream_tcp(query: &[u8], upstream: &crate::upstream::Upstream) -> Option<Vec<u8>> {
    let len = u16::try_from(query.len()).ok()?;
    let attempt = async {
        let mut stream = upstream.connect_host("1.1.1.1", 53).await.ok()?;
        stream.write_all(&len.to_be_bytes()).await.ok()?;
        stream.write_all(query).await.ok()?;
        stream.flush().await.ok()?;
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.ok()?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if resp_len < DNS_HEADER_LEN || resp_len > 65535 {
            return None;
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await.ok()?;
        Some(resp)
    };
    tokio::time::timeout(PROXY_DNS_TIMEOUT, attempt)
        .await
        .ok()
        .flatten()
}

/// Handle a hijacked DNS UDP query according to URAether's Clash routing rules.
pub async fn handle_dns_query(
    query: &[u8],
    dst_addr: SocketAddr,
    sup: &Arc<Supervisor>,
    cache: &Arc<DnsCache>,
) -> Option<Vec<u8>> {
    let domain = parse_query_domain(query);
    let if_index = sup.outbound_if_index();

    let Some(ref domain_str) = domain else {
        return query_direct_udp(query, dst_addr, if_index).await;
    };

    let decision = sup
        .route_table
        .read()
        .unwrap()
        .decide(RouteHost::Domain(domain_str.as_str()), 53);

    let resp = match decision.target {
        RouteTarget::Reject => return build_refused_response(query),
        RouteTarget::Direct => query_direct_udp(query, dst_addr, if_index).await,
        RouteTarget::Core(name) => {
            if let Some(backend) = sup.resolve_target(&name) {
                match query_upstream_tcp(query, &backend.upstream).await {
                    Some(r) => Some(r),
                    None => query_direct_udp(query, dst_addr, if_index).await,
                }
            } else {
                query_direct_udp(query, dst_addr, if_index).await
            }
        }
    };

    if let Some(ref pkt) = resp {
        for (ip, ttl) in parse_response_ips(pkt) {
            cache.insert(ip, domain_str.clone(), ttl);
        }
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_query(domain: &str) -> Vec<u8> {
        let mut pkt = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
        ];
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0x00);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
        pkt
    }

    #[test]
    fn parses_query_domain_and_refused_response() {
        let q = sample_query("api.openai.com");
        assert_eq!(parse_query_domain(&q).as_deref(), Some("api.openai.com"));

        let refused = build_refused_response(&q).unwrap();
        assert_eq!(&refused[0..2], &[0x12, 0x34]);
        assert_eq!(refused[2] & 0x80, 0x80); // QR=1
        assert_eq!(refused[3] & 0x0F, 5); // RCODE=REFUSED
    }

    #[test]
    fn parses_a_and_aaaa_answers_with_compression_pointers() {
        let mut pkt = sample_query("example.com");
        pkt[2] = 0x81;
        pkt[3] = 0x80;
        pkt[6] = 0x00;
        pkt[7] = 0x02; // ANCOUNT=2

        // Answer 1: compressed pointer to offset 12 (0xC00C), type A, class IN, TTL 120, 93.184.216.34
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        pkt.extend_from_slice(&120u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[93, 184, 216, 34]);

        // Answer 2: compressed pointer to offset 12, type AAAA, class IN, TTL 60, 2606:2800:220:1::1
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&[0x00, 0x1C, 0x00, 0x01]);
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&16u16.to_be_bytes());
        let v6: Ipv6Addr = "2606:2800:220:1::1".parse().unwrap();
        pkt.extend_from_slice(&v6.octets());

        let ips = parse_response_ips(&pkt);
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0], (IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 120));
        assert_eq!(ips[1], (IpAddr::V6(v6), 60));
    }

    #[test]
    fn dns_cache_stores_and_looks_up_domains() {
        let cache = DnsCache::new();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        cache.insert(ip, "Example.COM.".to_string(), 60);
        assert_eq!(cache.lookup(ip).as_deref(), Some("example.com"));
        assert!(cache.lookup("5.6.7.8".parse().unwrap()).is_none());
    }
}
