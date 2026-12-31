//! Pure-Rust loader and matcher for standard V2Ray/Clash/Loyalsoldier
//! `geoip.dat` and `geosite.dat` protobuf files with lazy category compilation
//! and lightweight built-in fallback data when `.dat` files are absent.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::UNIX_EPOCH;

use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::rules::is_private_ip;

pub const DEFAULT_GEOIP_URL: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat";
pub const DEFAULT_GEOSITE_URL: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat";

// --- Protobuf wire decoding helpers (zero external dependencies) ---

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for _ in 0..10 {
        let &byte = buf
            .get(*pos)
            .ok_or_else(|| "protobuf varint unexpectedly truncated".to_string())?;
        *pos += 1;
        if shift == 63 && byte > 1 {
            return Err("protobuf varint overflow".to_string());
        }
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err("protobuf varint exceeds 10 bytes".to_string())
}

fn read_len_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
    let len = read_varint(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| "protobuf length overflow".to_string())?;
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| "protobuf length-delimited field truncated".to_string())?;
    *pos = end;
    Ok(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u8) -> Result<(), String> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
            Ok(())
        }
        1 => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| "protobuf fixed64 overflow".to_string())?;
            if end > buf.len() {
                return Err("protobuf fixed64 truncated".to_string());
            }
            *pos = end;
            Ok(())
        }
        2 => {
            let _ = read_len_delimited(buf, pos)?;
            Ok(())
        }
        5 => {
            let end = pos
                .checked_add(4)
                .ok_or_else(|| "protobuf fixed32 overflow".to_string())?;
            if end > buf.len() {
                return Err("protobuf fixed32 truncated".to_string());
            }
            *pos = end;
            Ok(())
        }
        other => Err(format!("unsupported protobuf wire type: {other}")),
    }
}

fn read_first_string_field(msg: &[u8], target_field: u64) -> Result<Option<String>, String> {
    let mut pos = 0;
    while pos < msg.len() {
        let tag = read_varint(msg, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == target_field && wire_type == 2 {
            let bytes = read_len_delimited(msg, &mut pos)?;
            let s = std::str::from_utf8(bytes)
                .map_err(|e| format!("invalid UTF-8 in protobuf string field: {e}"))?;
            return Ok(Some(s.to_string()));
        }
        skip_field(msg, &mut pos, wire_type)?;
    }
    Ok(None)
}

// --- Range merging & binary search helpers ---

fn merge_u32_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

fn merge_u128_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

fn contains_u32(ranges: &[(u32, u32)], val: u32) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= val);
    idx > 0 && val <= ranges[idx - 1].1
}

fn contains_u128(ranges: &[(u128, u128)], val: u128) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= val);
    idx > 0 && val <= ranges[idx - 1].1
}

// --- GeoIP database ---

struct CompiledGeoIp {
    v4_ranges: Vec<(u32, u32)>,
    v6_ranges: Vec<(u128, u128)>,
    reverse_match: bool,
}

impl CompiledGeoIp {
    fn matches(&self, ip: IpAddr) -> bool {
        let in_ranges = match ip {
            IpAddr::V4(v4) => contains_u32(&self.v4_ranges, u32::from(v4)),
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    contains_u32(&self.v4_ranges, u32::from(v4))
                } else {
                    contains_u128(&self.v6_ranges, u128::from(v6))
                }
            }
        };
        if self.reverse_match {
            !in_ranges
        } else {
            in_ranges
        }
    }
}

pub struct GeoIpDb {
    raw: Arc<Vec<u8>>,
    index: HashMap<String, Vec<(usize, usize)>>,
    cache: RwLock<HashMap<String, Arc<CompiledGeoIp>>>,
    path: Option<PathBuf>,
    modified_secs: Option<u64>,
}

impl GeoIpDb {
    pub fn from_bytes(bytes: Vec<u8>, path: Option<PathBuf>, modified_secs: Option<u64>) -> Result<Self, String> {
        let mut index: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
        let mut pos = 0;
        while pos < bytes.len() {
            let tag = read_varint(&bytes, &mut pos)?;
            let field_num = tag >> 3;
            let wire_type = (tag & 0x07) as u8;
            if field_num == 1 && wire_type == 2 {
                let len = read_varint(&bytes, &mut pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| "geoip.dat entry length overflow".to_string())?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| "geoip.dat entry truncated".to_string())?;
                if let Some(code) = read_first_string_field(slice, 1)? {
                    let key = code.trim().to_ascii_uppercase();
                    if !key.is_empty() {
                        index.entry(key).or_default().push((pos, end));
                    }
                }
                pos = end;
            } else {
                skip_field(&bytes, &mut pos, wire_type)?;
            }
        }
        if index.is_empty() {
            return Err("geoip.dat 不包含有效的国家/地区条目".to_string());
        }
        Ok(Self {
            raw: Arc::new(bytes),
            index,
            cache: RwLock::new(HashMap::new()),
            path,
            modified_secs,
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("无法读取 geoip.dat ({}): {e}", path.display()))?;
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        let bytes = std::fs::read(path)
            .map_err(|e| format!("读取 geoip.dat 失败 ({}): {e}", path.display()))?;
        Self::from_bytes(bytes, Some(path.to_path_buf()), modified_secs)
    }

    pub fn has_code(&self, code: &str) -> bool {
        self.index.contains_key(&code.to_ascii_uppercase())
    }

    pub fn entries_count(&self) -> usize {
        self.index.len()
    }

    pub fn matches(&self, code: &str, ip: IpAddr) -> bool {
        let key = code.to_ascii_uppercase();
        if let Some(compiled) = self.cache.read().unwrap().get(&key).cloned() {
            return compiled.matches(ip);
        }
        let Some(spans) = self.index.get(&key) else {
            return false;
        };
        let compiled = Arc::new(self.compile_spans(spans));
        let res = compiled.matches(ip);
        self.cache.write().unwrap().insert(key, compiled);
        res
    }

    fn compile_spans(&self, spans: &[(usize, usize)]) -> CompiledGeoIp {
        let mut v4_ranges = Vec::new();
        let mut v6_ranges = Vec::new();
        let mut reverse_match = false;

        for &(start, end) in spans {
            let entry = &self.raw[start..end];
            let mut pos = 0;
            while pos < entry.len() {
                let Ok(tag) = read_varint(entry, &mut pos) else {
                    break;
                };
                let field_num = tag >> 3;
                let wire_type = (tag & 0x07) as u8;
                match (field_num, wire_type) {
                    (2, 2) => {
                        let Ok(cidr_bytes) = read_len_delimited(entry, &mut pos) else {
                            break;
                        };
                        if let Some((ip_slice, prefix)) = decode_cidr(cidr_bytes) {
                            if ip_slice.len() == 4 && prefix <= 32 {
                                let addr = u32::from_be_bytes([
                                    ip_slice[0],
                                    ip_slice[1],
                                    ip_slice[2],
                                    ip_slice[3],
                                ]);
                                let (s, e) = if prefix == 0 {
                                    (0u32, u32::MAX)
                                } else {
                                    let mask = u32::MAX << (32 - prefix);
                                    let lo = addr & mask;
                                    (lo, lo | !mask)
                                };
                                v4_ranges.push((s, e));
                            } else if ip_slice.len() == 16 && prefix <= 128 {
                                let mut arr = [0u8; 16];
                                arr.copy_from_slice(ip_slice);
                                let addr = u128::from_be_bytes(arr);
                                let (s, e) = if prefix == 0 {
                                    (0u128, u128::MAX)
                                } else {
                                    let mask = u128::MAX << (128 - prefix);
                                    let lo = addr & mask;
                                    (lo, lo | !mask)
                                };
                                v6_ranges.push((s, e));
                            }
                        }
                    }
                    (3, 0) => {
                        if let Ok(v) = read_varint(entry, &mut pos) {
                            if v != 0 {
                                reverse_match = true;
                            }
                        } else {
                            break;
                        }
                    }
                    _ => {
                        if skip_field(entry, &mut pos, wire_type).is_err() {
                            break;
                        }
                    }
                }
            }
        }

        CompiledGeoIp {
            v4_ranges: merge_u32_ranges(v4_ranges),
            v6_ranges: merge_u128_ranges(v6_ranges),
            reverse_match,
        }
    }

    pub fn info(&self) -> GeoDbInfo {
        GeoDbInfo {
            loaded: true,
            source: "dat".to_string(),
            path: self.path.as_ref().map(|p| p.display().to_string()),
            entries_count: self.index.len(),
            file_size: self.raw.len() as u64,
            modified_secs: self.modified_secs,
        }
    }
}

fn decode_cidr(buf: &[u8]) -> Option<(&[u8], u32)> {
    let mut pos = 0;
    let mut ip: Option<&[u8]> = None;
    let mut prefix: u32 = 0;
    let mut has_prefix = false;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos).ok()?;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 2) => {
                ip = Some(read_len_delimited(buf, &mut pos).ok()?);
            }
            (2, 0) => {
                prefix = read_varint(buf, &mut pos).ok()? as u32;
                has_prefix = true;
            }
            _ => skip_field(buf, &mut pos, wire_type).ok()?,
        }
    }
    let ip_slice = ip?;
    if !has_prefix {
        prefix = match ip_slice.len() {
            4 => 32,
            16 => 128,
            _ => return None,
        };
    }
    Some((ip_slice, prefix))
}

// --- GeoSite database ---

struct CompiledGeoSite {
    full: HashSet<String>,
    suffix: HashSet<String>,
    plain: Vec<String>,
    regex: Vec<Regex>,
}

impl CompiledGeoSite {
    fn matches(&self, lower_domain: &str) -> bool {
        if self.full.contains(lower_domain) {
            return true;
        }
        let mut s = lower_domain;
        loop {
            if self.suffix.contains(s) {
                return true;
            }
            match s.find('.') {
                Some(dot) => s = &s[dot + 1..],
                None => break,
            }
        }
        if self.plain.iter().any(|p| lower_domain.contains(p)) {
            return true;
        }
        self.regex.iter().any(|re| re.is_match(lower_domain))
    }
}

pub struct GeoSiteDb {
    raw: Arc<Vec<u8>>,
    index: HashMap<String, Vec<(usize, usize)>>,
    cache: RwLock<HashMap<String, Arc<CompiledGeoSite>>>,
    path: Option<PathBuf>,
    modified_secs: Option<u64>,
}

impl GeoSiteDb {
    pub fn from_bytes(bytes: Vec<u8>, path: Option<PathBuf>, modified_secs: Option<u64>) -> Result<Self, String> {
        let mut index: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
        let mut pos = 0;
        while pos < bytes.len() {
            let tag = read_varint(&bytes, &mut pos)?;
            let field_num = tag >> 3;
            let wire_type = (tag & 0x07) as u8;
            if field_num == 1 && wire_type == 2 {
                let len = read_varint(&bytes, &mut pos)? as usize;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| "geosite.dat entry length overflow".to_string())?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| "geosite.dat entry truncated".to_string())?;
                if let Some(code) = read_first_string_field(slice, 1)? {
                    let key = code.trim().to_ascii_lowercase();
                    if !key.is_empty() {
                        index.entry(key).or_default().push((pos, end));
                    }
                }
                pos = end;
            } else {
                skip_field(&bytes, &mut pos, wire_type)?;
            }
        }
        if index.is_empty() {
            return Err("geosite.dat 不包含有效的域名集合条目".to_string());
        }
        Ok(Self {
            raw: Arc::new(bytes),
            index,
            cache: RwLock::new(HashMap::new()),
            path,
            modified_secs,
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("无法读取 geosite.dat ({}): {e}", path.display()))?;
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        let bytes = std::fs::read(path)
            .map_err(|e| format!("读取 geosite.dat 失败 ({}): {e}", path.display()))?;
        Self::from_bytes(bytes, Some(path.to_path_buf()), modified_secs)
    }

    pub fn entries_count(&self) -> usize {
        self.index.len()
    }

    pub fn matches(&self, pattern: &str, lower_domain: &str) -> bool {
        let cache_key = pattern.to_ascii_lowercase();
        if let Some(compiled) = self.cache.read().unwrap().get(&cache_key).cloned() {
            return compiled.matches(lower_domain);
        }
        let (category, attr_filter) = match cache_key.split_once('@') {
            Some((c, a)) if !a.is_empty() => (c, Some(a)),
            _ => (cache_key.as_str(), None),
        };
        let Some(spans) = self.index.get(category) else {
            return false;
        };
        let compiled = Arc::new(self.compile_spans(spans, attr_filter));
        let res = compiled.matches(lower_domain);
        self.cache.write().unwrap().insert(cache_key, compiled);
        res
    }

    fn compile_spans(&self, spans: &[(usize, usize)], attr_filter: Option<&str>) -> CompiledGeoSite {
        let mut full = HashSet::new();
        let mut suffix = HashSet::new();
        let mut plain = Vec::new();
        let mut regex = Vec::new();

        for &(start, end) in spans {
            let entry = &self.raw[start..end];
            let mut pos = 0;
            while pos < entry.len() {
                let Ok(tag) = read_varint(entry, &mut pos) else {
                    break;
                };
                let field_num = tag >> 3;
                let wire_type = (tag & 0x07) as u8;
                if field_num == 2 && wire_type == 2 {
                    let Ok(domain_bytes) = read_len_delimited(entry, &mut pos) else {
                        break;
                    };
                    if let Some((dtype, value, attrs)) = decode_domain(domain_bytes) {
                        if let Some(want_attr) = attr_filter {
                            if !attrs.iter().any(|a| a == want_attr) {
                                continue;
                            }
                        }
                        let norm = value.trim_end_matches('.').to_ascii_lowercase();
                        if norm.is_empty() {
                            continue;
                        }
                        match dtype {
                            0 => plain.push(norm),
                            1 => {
                                if let Ok(re) = Regex::new(&value) {
                                    regex.push(re);
                                }
                            }
                            2 => {
                                let clean = norm.trim_start_matches('.').to_string();
                                if !clean.is_empty() {
                                    suffix.insert(clean);
                                }
                            }
                            3 => {
                                full.insert(norm);
                            }
                            _ => {}
                        }
                    }
                } else if skip_field(entry, &mut pos, wire_type).is_err() {
                    break;
                }
            }
        }

        CompiledGeoSite {
            full,
            suffix,
            plain,
            regex,
        }
    }

    pub fn info(&self) -> GeoDbInfo {
        GeoDbInfo {
            loaded: true,
            source: "dat".to_string(),
            path: self.path.as_ref().map(|p| p.display().to_string()),
            entries_count: self.index.len(),
            file_size: self.raw.len() as u64,
            modified_secs: self.modified_secs,
        }
    }
}

fn decode_domain(buf: &[u8]) -> Option<(u64, String, Vec<String>)> {
    let mut pos = 0;
    let mut dtype: u64 = 0;
    let mut value: Option<String> = None;
    let mut attrs = Vec::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos).ok()?;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 0) => {
                dtype = read_varint(buf, &mut pos).ok()?;
            }
            (2, 2) => {
                let bytes = read_len_delimited(buf, &mut pos).ok()?;
                value = Some(std::str::from_utf8(bytes).ok()?.to_string());
            }
            (3, 2) => {
                let attr_bytes = read_len_delimited(buf, &mut pos).ok()?;
                if let Ok(Some(k)) = read_first_string_field(attr_bytes, 1) {
                    let key = k.trim().to_ascii_lowercase();
                    if !key.is_empty() {
                        attrs.push(key);
                    }
                }
            }
            _ => skip_field(buf, &mut pos, wire_type).ok()?,
        }
    }
    Some((dtype, value?, attrs))
}

// --- Built-in lightweight fallback data (used when `.dat` files are not loaded) ---

/// Curated representative major CN IPv4 prefixes for lightweight offline `GEOIP,CN` fallback.
const CN_V4_CIDRS: &[&str] = &[
    "1.0.1.0/24",
    "1.0.2.0/23",
    "1.0.8.0/21",
    "1.0.32.0/19",
    "1.1.0.0/24",
    "1.2.0.0/23",
    "1.4.1.0/24",
    "1.4.4.0/22",
    "1.8.0.0/16",
    "1.12.0.0/14",
    "1.24.0.0/13",
    "1.45.0.0/16",
    "1.48.0.0/15",
    "1.50.0.0/16",
    "1.56.0.0/13",
    "1.68.0.0/14",
    "1.80.0.0/13",
    "1.88.0.0/14",
    "1.92.0.0/14",
    "1.116.0.0/14",
    "1.180.0.0/14",
    "1.184.0.0/15",
    "1.188.0.0/14",
    "1.192.0.0/13",
    "1.202.0.0/15",
    "1.204.0.0/14",
    "14.0.12.0/22",
    "14.16.0.0/12",
    "14.103.0.0/16",
    "14.104.0.0/13",
    "14.112.0.0/12",
    "14.128.0.0/15",
    "14.130.0.0/15",
    "14.144.0.0/12",
    "14.204.0.0/15",
    "14.208.0.0/12",
    "27.0.128.0/22",
    "27.8.0.0/13",
    "27.16.0.0/12",
    "27.36.0.0/14",
    "27.40.0.0/13",
    "27.50.128.0/17",
    "27.54.192.0/18",
    "27.115.0.0/17",
    "27.128.0.0/15",
    "27.148.0.0/14",
    "27.152.0.0/13",
    "27.184.0.0/13",
    "27.192.0.0/11",
    "27.224.0.0/14",
    "36.0.0.0/11",
    "36.32.0.0/14",
    "36.40.0.0/13",
    "36.48.0.0/14",
    "36.56.0.0/13",
    "36.96.0.0/11",
    "36.128.0.0/10",
    "36.192.0.0/12",
    "36.248.0.0/14",
    "39.64.0.0/11",
    "39.96.0.0/13",
    "39.104.0.0/14",
    "39.108.0.0/16",
    "39.128.0.0/10",
    "42.4.0.0/14",
    "42.48.0.0/14",
    "42.52.0.0/14",
    "42.56.0.0/16",
    "42.62.0.0/15",
    "42.80.0.0/13",
    "42.88.0.0/13",
    "42.96.0.0/14",
    "42.100.0.0/15",
    "42.120.0.0/14",
    "42.156.0.0/14",
    "42.176.0.0/12",
    "42.192.0.0/14",
    "42.224.0.0/12",
    "42.240.0.0/14",
    "42.248.0.0/15",
    "43.224.0.0/14",
    "43.240.0.0/14",
    "47.92.0.0/14",
    "47.96.0.0/11",
    "49.4.0.0/14",
    "49.64.0.0/11",
    "49.112.0.0/13",
    "49.120.0.0/15",
    "49.220.0.0/14",
    "49.232.0.0/14",
    "58.14.0.0/15",
    "58.16.0.0/13",
    "58.24.0.0/15",
    "58.30.0.0/15",
    "58.32.0.0/11",
    "58.66.0.0/15",
    "58.68.128.0/17",
    "58.82.0.0/15",
    "58.100.0.0/14",
    "58.116.0.0/14",
    "58.128.0.0/13",
    "58.144.0.0/16",
    "58.154.0.0/15",
    "58.192.0.0/12",
    "58.208.0.0/12",
    "58.240.0.0/12",
    "59.32.0.0/11",
    "59.64.0.0/11",
    "59.108.0.0/14",
    "59.112.0.0/15",
    "59.151.0.0/17",
    "59.172.0.0/14",
    "60.0.0.0/11",
    "60.160.0.0/11",
    "60.192.0.0/12",
    "60.208.0.0/13",
    "60.216.0.0/15",
    "60.220.0.0/14",
    "60.247.0.0/16",
    "61.4.64.0/20",
    "61.48.0.0/13",
    "61.128.0.0/10",
    "101.0.0.0/12",
    "101.16.0.0/12",
    "101.32.0.0/13",
    "101.40.0.0/14",
    "101.64.0.0/11",
    "101.96.0.0/12",
    "101.128.0.0/13",
    "101.192.0.0/12",
    "101.224.0.0/12",
    "101.240.0.0/12",
    "103.3.152.0/22",
    "106.0.0.0/10",
    "106.64.0.0/11",
    "106.96.0.0/11",
    "110.0.0.0/8",
    "111.0.0.0/10",
    "111.64.0.0/11",
    "111.112.0.0/12",
    "111.128.0.0/10",
    "111.192.0.0/10",
    "112.0.0.0/9",
    "112.128.0.0/11",
    "112.192.0.0/14",
    "112.224.0.0/11",
    "113.0.0.0/11",
    "113.56.0.0/14",
    "113.64.0.0/10",
    "113.128.0.0/11",
    "113.194.0.0/15",
    "113.200.0.0/13",
    "113.208.0.0/12",
    "113.224.0.0/12",
    "113.240.0.0/13",
    "114.16.0.0/12",
    "114.54.0.0/15",
    "114.64.0.0/11",
    "114.96.0.0/11",
    "114.128.0.0/12",
    "114.192.0.0/10",
    "115.16.0.0/12",
    "115.48.0.0/12",
    "115.148.0.0/14",
    "115.152.0.0/13",
    "115.168.0.0/14",
    "115.172.0.0/14",
    "115.192.0.0/11",
    "115.224.0.0/12",
    "116.0.0.0/11",
    "116.52.0.0/14",
    "116.64.0.0/10",
    "116.128.0.0/10",
    "116.192.0.0/11",
    "116.224.0.0/11",
    "117.0.0.0/10",
    "117.64.0.0/10",
    "117.128.0.0/10",
    "118.16.0.0/12",
    "118.64.0.0/10",
    "118.128.0.0/11",
    "118.176.0.0/12",
    "118.192.0.0/12",
    "118.208.0.0/12",
    "118.224.0.0/11",
    "119.0.0.0/11",
    "119.32.0.0/11",
    "119.64.0.0/12",
    "119.80.0.0/14",
    "119.96.0.0/11",
    "119.128.0.0/10",
    "119.192.0.0/10",
    "120.0.0.0/10",
    "120.64.0.0/11",
    "120.128.0.0/11",
    "120.192.0.0/10",
    "121.0.0.0/11",
    "121.32.0.0/13",
    "121.40.0.0/14",
    "121.48.0.0/12",
    "121.68.0.0/14",
    "121.76.0.0/15",
    "121.192.0.0/11",
    "121.224.0.0/11",
    "122.0.0.0/10",
    "122.64.0.0/10",
    "122.128.0.0/11",
    "122.192.0.0/11",
    "122.224.0.0/11",
    "123.0.0.0/10",
    "123.64.0.0/11",
    "123.96.0.0/11",
    "123.128.0.0/10",
    "123.192.0.0/11",
    "123.232.0.0/13",
    "123.240.0.0/12",
    "124.0.0.0/11",
    "124.32.0.0/11",
    "124.64.0.0/10",
    "124.128.0.0/11",
    "124.160.0.0/11",
    "124.192.0.0/11",
    "124.224.0.0/11",
    "125.32.0.0/11",
    "125.64.0.0/10",
    "125.128.0.0/10",
    "125.192.0.0/11",
    "140.205.0.0/16",
    "140.206.0.0/15",
    "140.237.0.0/16",
    "140.240.0.0/12",
    "180.76.0.0/16",
    "180.96.0.0/11",
    "180.128.0.0/10",
    "182.16.0.0/12",
    "182.32.0.0/11",
    "182.80.0.0/12",
    "182.96.0.0/11",
    "182.128.0.0/11",
    "182.192.0.0/11",
    "183.0.0.0/10",
    "183.64.0.0/10",
    "183.128.0.0/11",
    "183.160.0.0/12",
    "183.184.0.0/13",
    "183.192.0.0/10",
    "202.96.0.0/12",
    "202.112.0.0/12",
    "203.81.0.0/16",
    "211.64.0.0/12",
    "211.80.0.0/12",
    "211.96.0.0/12",
    "211.136.0.0/13",
    "211.144.0.0/12",
    "218.0.0.0/10",
    "218.64.0.0/10",
    "218.128.0.0/11",
    "218.192.0.0/11",
    "219.128.0.0/10",
    "219.192.0.0/10",
    "220.112.0.0/12",
    "220.128.0.0/10",
    "220.192.0.0/10",
    "221.0.0.0/11",
    "221.128.0.0/10",
    "221.192.0.0/10",
    "222.0.0.0/10",
    "222.64.0.0/10",
    "222.128.0.0/10",
    "222.192.0.0/10",
    "223.0.0.0/11",
    "223.64.0.0/10",
    "223.160.0.0/11",
    "223.192.0.0/11",
];

fn fallback_cn_nets() -> &'static [IpNet] {
    static NETS: OnceLock<Vec<IpNet>> = OnceLock::new();
    NETS.get_or_init(|| {
        CN_V4_CIDRS
            .iter()
            .filter_map(|s| s.parse::<IpNet>().ok())
            .collect()
    })
}

pub fn is_cn_ip(ip: IpAddr) -> bool {
    match_geoip("CN", ip)
}

fn is_cn_ip_fallback(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => return false,
        },
        other => other,
    };
    fallback_cn_nets().iter().any(|net| net.contains(&ip))
}

const FALLBACK_PRIVATE_SUFFIXES: &[&str] = &["localhost", "local", "lan", "internal"];

const FALLBACK_CN_SUFFIXES: &[&str] = &[
    "cn",
    "baidu.com",
    "bdstatic.com",
    "qq.com",
    "weixin.qq.com",
    "gtimg.com",
    "taobao.com",
    "tmall.com",
    "alicdn.com",
    "aliyun.com",
    "alipay.com",
    "jd.com",
    "360buyimg.com",
    "bilibili.com",
    "hdslb.com",
    "zhihu.com",
    "163.com",
    "126.com",
    "weibo.com",
    "douyin.com",
    "bytedance.com",
    "meituan.com",
];

const FALLBACK_ADS_SUFFIXES: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
];

const FALLBACK_OPENAI_SUFFIXES: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "sora.com",
];

const FALLBACK_ANTHROPIC_SUFFIXES: &[&str] = &[
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
];

const FALLBACK_GEMINI_SUFFIXES: &[&str] = &[
    "gemini.google.com",
    "aistudio.google.com",
    "generativelanguage.googleapis.com",
    "makersuite.google.com",
    "deepmind.com",
    "deepmind.google",
    "ai.google.dev",
    "notebooklm.google.com",
    "labs.google",
];

const FALLBACK_AI_EXTRA_SUFFIXES: &[&str] = &[
    "antigravity.google",
    "antigravity-pa.googleapis.com",
    "perplexity.ai",
    "x.ai",
    "grok.com",
    "cursor.sh",
    "cursor.com",
    "poe.com",
    "mistral.ai",
    "groq.com",
    "midjourney.com",
    "huggingface.co",
    "openrouter.ai",
];

fn matches_any_suffix(lower_domain: &str, suffixes: &[&str]) -> bool {
    suffixes
        .iter()
        .any(|suf| lower_domain == *suf || lower_domain.ends_with(&format!(".{suf}")))
}

fn match_geosite_fallback(category: &str, lower_domain: &str) -> bool {
    match category {
        "private" => matches_any_suffix(lower_domain, FALLBACK_PRIVATE_SUFFIXES),
        "cn" => matches_any_suffix(lower_domain, FALLBACK_CN_SUFFIXES),
        "category-ads-all" => matches_any_suffix(lower_domain, FALLBACK_ADS_SUFFIXES),
        "openai" => matches_any_suffix(lower_domain, FALLBACK_OPENAI_SUFFIXES),
        "anthropic" => matches_any_suffix(lower_domain, FALLBACK_ANTHROPIC_SUFFIXES),
        "google-gemini" => matches_any_suffix(lower_domain, FALLBACK_GEMINI_SUFFIXES),
        "category-ai-!cn" => {
            matches_any_suffix(lower_domain, FALLBACK_OPENAI_SUFFIXES)
                || matches_any_suffix(lower_domain, FALLBACK_ANTHROPIC_SUFFIXES)
                || matches_any_suffix(lower_domain, FALLBACK_GEMINI_SUFFIXES)
                || matches_any_suffix(lower_domain, FALLBACK_AI_EXTRA_SUFFIXES)
        }
        _ => false,
    }
}

// --- Global GeoData store & public API ---

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeoDbInfo {
    pub loaded: bool,
    pub source: String,
    pub path: Option<String>,
    pub entries_count: usize,
    pub file_size: u64,
    pub modified_secs: Option<u64>,
}

impl GeoDbInfo {
    fn builtin(entries_count: usize) -> Self {
        Self {
            loaded: false,
            source: "builtin".to_string(),
            path: None,
            entries_count,
            file_size: 0,
            modified_secs: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeoDataStatus {
    pub geoip: GeoDbInfo,
    pub geosite: GeoDbInfo,
    pub default_geoip_url: String,
    pub default_geosite_url: String,
}

#[derive(Default)]
struct GeoDataStore {
    geoip: Option<Arc<GeoIpDb>>,
    geosite: Option<Arc<GeoSiteDb>>,
}

fn global_store() -> &'static RwLock<GeoDataStore> {
    static STORE: OnceLock<RwLock<GeoDataStore>> = OnceLock::new();
    STORE.get_or_init(|| RwLock::new(GeoDataStore::default()))
}

pub fn load_geoip_file(path: &Path) -> Result<GeoDbInfo, String> {
    let db = Arc::new(GeoIpDb::from_file(path)?);
    let info = db.info();
    global_store().write().unwrap().geoip = Some(db);
    Ok(info)
}

pub fn load_geosite_file(path: &Path) -> Result<GeoDbInfo, String> {
    let db = Arc::new(GeoSiteDb::from_file(path)?);
    let info = db.info();
    global_store().write().unwrap().geosite = Some(db);
    Ok(info)
}

pub fn load_geoip_bytes(bytes: Vec<u8>, source_path: Option<PathBuf>) -> Result<GeoDbInfo, String> {
    let modified_secs = source_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok())
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    let db = Arc::new(GeoIpDb::from_bytes(bytes, source_path, modified_secs)?);
    let info = db.info();
    global_store().write().unwrap().geoip = Some(db);
    Ok(info)
}

pub fn load_geosite_bytes(bytes: Vec<u8>, source_path: Option<PathBuf>) -> Result<GeoDbInfo, String> {
    let modified_secs = source_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok())
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    let db = Arc::new(GeoSiteDb::from_bytes(bytes, source_path, modified_secs)?);
    let info = db.info();
    global_store().write().unwrap().geosite = Some(db);
    Ok(info)
}

#[cfg(test)]
pub fn clear_geodata() {
    let mut store = global_store().write().unwrap();
    store.geoip = None;
    store.geosite = None;
}

pub fn geo_status() -> GeoDataStatus {
    let store = global_store().read().unwrap();
    let geoip = store
        .geoip
        .as_ref()
        .map(|db| db.info())
        .unwrap_or_else(|| GeoDbInfo::builtin(2));
    let geosite = store
        .geosite
        .as_ref()
        .map(|db| db.info())
        .unwrap_or_else(|| GeoDbInfo::builtin(7));
    GeoDataStatus {
        geoip,
        geosite,
        default_geoip_url: DEFAULT_GEOIP_URL.to_string(),
        default_geosite_url: DEFAULT_GEOSITE_URL.to_string(),
    }
}

pub fn match_geoip(code: &str, ip: IpAddr) -> bool {
    let upper = code.to_ascii_uppercase();
    let db = global_store().read().unwrap().geoip.clone();
    if upper == "PRIVATE" || upper == "LAN" {
        if is_private_ip(ip) {
            return true;
        }
        return db
            .as_ref()
            .is_some_and(|d| d.has_code("PRIVATE") && d.matches("PRIVATE", ip));
    }
    if let Some(d) = db {
        return d.matches(&upper, ip);
    }
    if upper == "CN" {
        return is_cn_ip_fallback(ip);
    }
    false
}

pub fn match_geosite(pattern: &str, domain: &str) -> bool {
    let lower_domain = domain.trim_end_matches('.').to_ascii_lowercase();
    if lower_domain.is_empty() {
        return false;
    }
    let lower_pattern = pattern.trim().to_ascii_lowercase();
    let db = global_store().read().unwrap().geosite.clone();
    if let Some(d) = db {
        return d.matches(&lower_pattern, &lower_domain);
    }
    let category = lower_pattern
        .split_once('@')
        .map(|(c, _)| c)
        .unwrap_or(&lower_pattern);
    match_geosite_fallback(category, &lower_domain)
}

/// Discovers a geodata file (e.g. `geoip.dat` or `geosite.dat`) by checking:
/// custom path -> caller-supplied extra dirs -> exe dir / `bin/` / parent `bin/` -> cwd / `bin/`.
pub fn discover_geodata_file(
    custom: Option<&str>,
    extra_dirs: &[PathBuf],
    filename: &str,
) -> Option<PathBuf> {
    if let Some(raw) = custom.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    for dir in extra_dirs {
        let cand = dir.join(filename);
        if cand.is_file() {
            return Some(cand);
        }
    }
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            dirs.push(d.to_path_buf());
            dirs.push(d.join("bin"));
            let mut cur = d;
            for _ in 0..5 {
                if let Some(parent) = cur.parent() {
                    dirs.push(parent.join("bin"));
                    cur = parent;
                } else {
                    break;
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.clone());
        dirs.push(cwd.join("bin"));
        dirs.push(cwd.join("..").join("bin"));
        dirs.push(cwd.join("..").join("..").join("bin"));
    }
    for dir in dirs {
        let cand = dir.join(filename);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_tag(field: u64, wire: u8, out: &mut Vec<u8>) {
        encode_varint((field << 3) | u64::from(wire), out);
    }

    fn encode_bytes_field(field: u64, data: &[u8], out: &mut Vec<u8>) {
        encode_tag(field, 2, out);
        encode_varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    fn encode_cidr(ip: &[u8], prefix: u32) -> Vec<u8> {
        let mut out = Vec::new();
        encode_bytes_field(1, ip, &mut out);
        encode_tag(2, 0, &mut out);
        encode_varint(u64::from(prefix), &mut out);
        out
    }

    fn encode_geoip_entry(code: &str, cidrs: &[(&[u8], u32)], reverse: bool) -> Vec<u8> {
        let mut out = Vec::new();
        encode_bytes_field(1, code.as_bytes(), &mut out);
        for &(ip, prefix) in cidrs {
            let c = encode_cidr(ip, prefix);
            encode_bytes_field(2, &c, &mut out);
        }
        if reverse {
            encode_tag(3, 0, &mut out);
            encode_varint(1, &mut out);
        }
        // Include an unknown fixed32 field to verify skip_field robustness.
        encode_tag(15, 5, &mut out);
        out.extend_from_slice(&42u32.to_le_bytes());
        out
    }

    fn encode_domain_entry(dtype: u64, value: &str, attrs: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_tag(1, 0, &mut out);
        encode_varint(dtype, &mut out);
        encode_bytes_field(2, value.as_bytes(), &mut out);
        for &a in attrs {
            let mut ab = Vec::new();
            encode_bytes_field(1, a.as_bytes(), &mut ab);
            encode_tag(2, 0, &mut ab);
            encode_varint(1, &mut ab);
            encode_bytes_field(3, &ab, &mut out);
        }
        out
    }

    fn encode_geosite_entry(code: &str, domains: &[(u64, &str, &[&str])]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_bytes_field(1, code.as_bytes(), &mut out);
        for &(dtype, val, attrs) in domains {
            let d = encode_domain_entry(dtype, val, attrs);
            encode_bytes_field(2, &d, &mut out);
        }
        // Include an unknown fixed64 field to verify skip_field robustness.
        encode_tag(14, 1, &mut out);
        out.extend_from_slice(&99u64.to_le_bytes());
        out
    }

    #[test]
    fn decodes_and_matches_geoip_v4_v6_and_reverse() {
        let mut list = Vec::new();
        let us = encode_geoip_entry(
            "us",
            &[
                (&[8, 8, 8, 0], 24),
                (&[8, 8, 9, 0], 24), // adjacent to test merging
                (&[0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 32),
            ],
            false,
        );
        let not_cn = encode_geoip_entry("notcn", &[(&[114, 114, 114, 0], 24)], true);
        encode_bytes_field(1, &us, &mut list);
        encode_bytes_field(1, &not_cn, &mut list);

        let db = GeoIpDb::from_bytes(list, None, None).unwrap();
        assert_eq!(db.entries_count(), 2);
        assert!(db.matches("US", "8.8.8.8".parse().unwrap()));
        assert!(db.matches("us", "8.8.9.255".parse().unwrap()));
        assert!(!db.matches("US", "1.1.1.1".parse().unwrap()));
        assert!(db.matches("US", "::ffff:8.8.8.8".parse().unwrap()));
        assert!(db.matches("US", "2001:4860::8888".parse().unwrap()));
        assert!(!db.matches("US", "2606:4700::1111".parse().unwrap()));

        assert!(!db.matches("NOTCN", "114.114.114.114".parse().unwrap()));
        assert!(db.matches("NOTCN", "8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn decodes_and_matches_geosite_all_types_and_attrs() {
        let mut list = Vec::new();
        let google = encode_geosite_entry(
            "GOOGLE",
            &[
                (2, "google.com", &[]),
                (3, "exact.example.net", &[]),
                (0, "googleapis-kw", &[]),
                (1, r"^ai-[0-9]+\.test$", &[]),
                (2, "google.cn", &["cn"]),
                (2, "gstatic.com", &["ads", "cn"]),
            ],
        );
        encode_bytes_field(1, &google, &mut list);

        let db = GeoSiteDb::from_bytes(list, None, None).unwrap();
        assert_eq!(db.entries_count(), 1);
        assert!(db.matches("google", "google.com"));
        assert!(db.matches("google", "gemini.google.com"));
        assert!(!db.matches("google", "mygoogle.com"));
        assert!(db.matches("google", "exact.example.net"));
        assert!(!db.matches("google", "sub.exact.example.net"));
        assert!(db.matches("google", "foo-googleapis-kw.org"));
        assert!(db.matches("google", "ai-42.test"));
        assert!(!db.matches("google", "ai-xx.test"));
        assert!(db.matches("google@cn", "dl.google.cn"));
        assert!(db.matches("google@cn", "fonts.gstatic.com"));
        assert!(!db.matches("google@cn", "www.google.com"));
        assert!(!db.matches("unknown", "google.com"));
    }

    #[test]
    fn fallback_matching_works_without_dat() {
        assert!(match_geosite_fallback("private", "localhost"));
        assert!(match_geosite_fallback("private", "printer.local"));
        assert!(match_geosite_fallback("cn", "www.baidu.com"));
        assert!(match_geosite_fallback("cn", "example.cn"));
        assert!(match_geosite_fallback("openai", "chat.openai.com"));
        assert!(match_geosite_fallback("anthropic", "claude.ai"));
        assert!(match_geosite_fallback("google-gemini", "gemini.google.com"));
        assert!(match_geosite_fallback("category-ai-!cn", "antigravity.google"));
        assert!(is_cn_ip_fallback("114.114.114.114".parse().unwrap()));
        assert!(!is_cn_ip_fallback("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn loads_real_dat_files_when_present() {
        let geoip_path = Path::new("../bin/geoip.dat");
        let geosite_path = Path::new("../bin/geosite.dat");
        if geoip_path.is_file() {
            let db = GeoIpDb::from_file(geoip_path).expect("failed to parse real geoip.dat");
            assert!(db.entries_count() > 200, "unexpected geoip count: {}", db.entries_count());
            assert!(db.matches("CN", "114.114.114.114".parse().unwrap()));
            assert!(db.matches("US", "8.8.8.8".parse().unwrap()));
            assert!(!db.matches("CN", "8.8.8.8".parse().unwrap()));
            assert!(db.matches("PRIVATE", "192.168.1.1".parse().unwrap()));
            println!("real geoip.dat OK: {} entries", db.entries_count());
        }
        if geosite_path.is_file() {
            let db = GeoSiteDb::from_file(geosite_path).expect("failed to parse real geosite.dat");
            assert!(db.entries_count() > 500, "unexpected geosite count: {}", db.entries_count());
            assert!(db.matches("cn", "www.baidu.com"));
            assert!(db.matches("private", "localhost"));
            assert!(db.matches("openai", "api.openai.com"));
            assert!(db.matches("anthropic", "claude.ai"));
            assert!(db.matches("category-ai-!cn", "chatgpt.com"));
            assert!(db.matches("google@cn", "fonts.gstatic.com") || db.matches("google@cn", "google.cn"));
            println!(
                "real geosite.dat OK: {} entries (google-gemini={} ads={})",
                db.entries_count(),
                db.matches("google-gemini", "gemini.google.com"),
                db.matches("category-ads-all", "doubleclick.net")
            );
        }
    }
}
