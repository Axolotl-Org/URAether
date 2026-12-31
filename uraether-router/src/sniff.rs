//! Lightweight TLS ClientHello SNI and HTTP `Host:` header sniffer.

use std::net::IpAddr;

const TLS_HANDSHAKE: u8 = 0x16;
const TLS_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;
const SNI_HOST_NAME: u8 = 0x00;
const MAX_HOST_LEN: usize = 253;

pub const PEEK_BUDGET: usize = 4096;

pub fn hostname(buf: &[u8]) -> Option<String> {
    tls_sni(buf).or_else(|| http_host(buf))
}

fn be16(buf: &[u8], at: usize) -> Option<usize> {
    let hi = *buf.get(at)? as usize;
    let lo = *buf.get(at + 1)? as usize;
    Some((hi << 8) | lo)
}

fn be24(buf: &[u8], at: usize) -> Option<usize> {
    let a = *buf.get(at)? as usize;
    let b = *buf.get(at + 1)? as usize;
    let c = *buf.get(at + 2)? as usize;
    Some((a << 16) | (b << 8) | c)
}

fn plausible_host(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_HOST_LEN {
        return None;
    }
    let name = std::str::from_utf8(raw).ok()?.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > MAX_HOST_LEN || !name.contains('.') {
        return None;
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
    {
        return None;
    }
    if name.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

pub fn tls_sni(buf: &[u8]) -> Option<String> {
    if *buf.first()? != TLS_HANDSHAKE {
        return None;
    }
    let record_len = be16(buf, 3)?;
    let record_end = 5usize.checked_add(record_len)?.min(buf.len());
    let body = buf.get(5..record_end)?;
    if *body.first()? != TLS_CLIENT_HELLO {
        return None;
    }
    let hello_len = be24(body, 1)?;
    let hello_end = 4usize.checked_add(hello_len)?.min(body.len());
    let hello = body.get(4..hello_end)?;

    let mut at = 2 + 32;
    let session_len = *hello.get(at)? as usize;
    at = at.checked_add(1 + session_len)?;
    let cipher_len = be16(hello, at)?;
    at = at.checked_add(2 + cipher_len)?;
    let compression_len = *hello.get(at)? as usize;
    at = at.checked_add(1 + compression_len)?;
    let extensions_len = be16(hello, at)?;
    at = at.checked_add(2)?;
    let extensions_end = at.checked_add(extensions_len)?.min(hello.len());

    while at + 4 <= extensions_end {
        let kind = be16(hello, at)? as u16;
        let len = be16(hello, at + 2)?;
        let start = at + 4;
        let end = start.checked_add(len)?;
        if end > extensions_end {
            return None;
        }
        if kind == EXT_SERVER_NAME {
            let data = hello.get(start..end)?;
            let list_len = be16(data, 0)?;
            let list_end = 2usize.checked_add(list_len)?.min(data.len());
            let mut pos = 2;
            while pos + 3 <= list_end {
                let name_type = *data.get(pos)?;
                let name_len = be16(data, pos + 1)?;
                let nstart = pos + 3;
                let nend = nstart.checked_add(name_len)?;
                if nend > list_end {
                    return None;
                }
                if name_type == SNI_HOST_NAME {
                    return plausible_host(data.get(nstart..nend)?);
                }
                pos = nend;
            }
            return None;
        }
        at = end;
    }
    None
}

pub fn http_host(buf: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(buf).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let host_raw = v.trim();
                let host = if let Some(rest) = host_raw.strip_prefix('[') {
                    rest.split_once(']')?.0
                } else {
                    host_raw.rsplit_once(':').map(|(h, _)| h).unwrap_or(host_raw)
                };
                return plausible_host(host.as_bytes());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_http_host() {
        let req = b"GET / HTTP/1.1\r\nHost: example.com:8080\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(hostname(req).as_deref(), Some("example.com"));
    }

    #[test]
    fn ignores_ip_host() {
        let req = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n";
        assert_eq!(hostname(req), None);
    }
}
