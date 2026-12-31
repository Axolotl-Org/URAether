use std::net::IpAddr;

use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "lowercase")]
pub enum RouteTarget {
    Direct,
    Reject,
    Core(String),
}

impl RouteTarget {
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
        match trimmed.to_ascii_uppercase().as_str() {
            "DIRECT" => RouteTarget::Direct,
            "REJECT" | "BLOCK" | "DROP" => RouteTarget::Reject,
            _ => RouteTarget::Core(trimmed.to_string()),
        }
    }

    pub fn display_name(&self) -> &str {
        match self {
            RouteTarget::Direct => "DIRECT",
            RouteTarget::Reject => "REJECT",
            RouteTarget::Core(name) => name.as_str(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING-KEBAB-CASE")]
pub enum RuleType {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    IpCidr,
    IpCidr6,
    DstPort,
    GeoIp,
    Match,
}

impl RuleType {
    pub fn as_clash_str(self) -> &'static str {
        match self {
            RuleType::Domain => "DOMAIN",
            RuleType::DomainSuffix => "DOMAIN-SUFFIX",
            RuleType::DomainKeyword => "DOMAIN-KEYWORD",
            RuleType::DomainRegex => "DOMAIN-REGEX",
            RuleType::IpCidr => "IP-CIDR",
            RuleType::IpCidr6 => "IP-CIDR6",
            RuleType::DstPort => "DST-PORT",
            RuleType::GeoIp => "GEOIP",
            RuleType::Match => "MATCH",
        }
    }

    pub fn from_clash_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "DOMAIN" | "FULL" => Some(RuleType::Domain),
            "DOMAIN-SUFFIX" | "SUFFIX" => Some(RuleType::DomainSuffix),
            "DOMAIN-KEYWORD" | "KEYWORD" => Some(RuleType::DomainKeyword),
            "DOMAIN-REGEX" | "REGEX" | "REGEXP" => Some(RuleType::DomainRegex),
            "IP-CIDR" | "IPCIRD" => Some(RuleType::IpCidr),
            "IP-CIDR6" => Some(RuleType::IpCidr6),
            "DST-PORT" | "PORT" => Some(RuleType::DstPort),
            "GEOIP" => Some(RuleType::GeoIp),
            "MATCH" | "FINAL" => Some(RuleType::Match),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum RouteHost<'a> {
    Domain(&'a str),
    Ip(IpAddr),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClashRule {
    pub raw: String,
    pub rule_type: RuleType,
    pub pattern: String,
    pub target: RouteTarget,
    #[serde(default)]
    pub no_resolve: bool,
    #[serde(skip)]
    compiled_regex: Option<Regex>,
    #[serde(skip)]
    compiled_net: Option<IpNet>,
    #[serde(skip)]
    compiled_port: Option<(u16, u16)>,
}

impl PartialEq for ClashRule {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
            && self.rule_type == other.rule_type
            && self.pattern == other.pattern
            && self.target == other.target
            && self.no_resolve == other.no_resolve
    }
}

impl Eq for ClashRule {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleParseError {
    pub line: usize,
    pub text: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteDecision {
    pub target: RouteTarget,
    pub matched_rule_index: Option<usize>,
    pub matched_rule: Option<String>,
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Curated representative major CN IPv4 prefixes for lightweight offline `GEOIP,CN` matching.
/// For exhaustive precision users can also attach explicit `IP-CIDR` rules.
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

fn cn_nets() -> &'static [IpNet] {
    static NETS: std::sync::OnceLock<Vec<IpNet>> = std::sync::OnceLock::new();
    NETS.get_or_init(|| {
        CN_V4_CIDRS
            .iter()
            .filter_map(|s| s.parse::<IpNet>().ok())
            .collect()
    })
}

pub fn is_cn_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => return false,
        },
        other => other,
    };
    cn_nets().iter().any(|net| net.contains(&ip))
}

fn strip_rule_prefix(line: &str) -> &str {
    let trimmed = line.trim();
    let stripped = trimmed.strip_prefix('-').map(str::trim).unwrap_or(trimmed);
    stripped
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
}

fn parse_port_range(raw: &str) -> Option<(u16, u16)> {
    let s = raw.trim();
    if let Some((a, b)) = s.split_once('-') {
        let lo = a.trim().parse::<u16>().ok()?;
        let hi = b.trim().parse::<u16>().ok()?;
        Some(if hi < lo { (hi, lo) } else { (lo, hi) })
    } else {
        let p = s.parse::<u16>().ok()?;
        Some((p, p))
    }
}

fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('*')
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

impl ClashRule {
    pub fn parse(line: &str) -> Result<Option<Self>, String> {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            return Ok(None);
        }
        let body = strip_rule_prefix(trimmed);
        if body.is_empty() || body.starts_with('#') {
            return Ok(None);
        }

        let parts: Vec<&str> = body.split(',').map(str::trim).collect();
        if parts.is_empty() {
            return Ok(None);
        }

        let Some(rule_type) = RuleType::from_clash_str(parts[0]) else {
            return Err(format!("不支持的规则类型 '{}'", parts[0]));
        };

        if rule_type == RuleType::Match {
            if parts.len() < 2 || parts[1].is_empty() {
                return Err("MATCH 规则缺少目标策略，例如: MATCH,WARP".to_string());
            }
            let target = RouteTarget::parse(parts[1]);
            let raw = format!("MATCH,{}", target.display_name());
            return Ok(Some(ClashRule {
                raw,
                rule_type,
                pattern: String::new(),
                target,
                no_resolve: false,
                compiled_regex: None,
                compiled_net: None,
                compiled_port: None,
            }));
        }

        if parts.len() < 3 {
            return Err(format!(
                "{} 规则格式应为 TYPE,PATTERN,TARGET",
                rule_type.as_clash_str()
            ));
        }

        let raw_pattern = parts[1].trim_matches('"').trim_matches('\'').trim();
        if raw_pattern.is_empty() {
            return Err(format!("{} 规则的匹配内容不能为空", rule_type.as_clash_str()));
        }

        let target_raw = parts[2].trim();
        if target_raw.is_empty() {
            return Err(format!("{} 规则的目标策略不能为空", rule_type.as_clash_str()));
        }
        let target = RouteTarget::parse(target_raw);

        let no_resolve = parts
            .iter()
            .skip(3)
            .any(|p| p.eq_ignore_ascii_case("no-resolve"));

        let mut compiled_regex = None;
        let mut compiled_net = None;
        let mut compiled_port = None;
        let pattern = match rule_type {
            RuleType::Domain | RuleType::DomainSuffix => {
                let norm = normalize_domain(raw_pattern);
                if norm.is_empty() {
                    return Err("域名不能为空".to_string());
                }
                norm
            }
            RuleType::DomainKeyword => raw_pattern.to_ascii_lowercase(),
            RuleType::DomainRegex => {
                let re = Regex::new(raw_pattern)
                    .map_err(|e| format!("无效的正则表达式 '{raw_pattern}': {e}"))?;
                compiled_regex = Some(re);
                raw_pattern.to_string()
            }
            RuleType::IpCidr | RuleType::IpCidr6 => {
                let net = raw_pattern
                    .parse::<IpNet>()
                    .or_else(|_| raw_pattern.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| format!("无效的 IP/CIDR '{raw_pattern}'"))?;
                if rule_type == RuleType::IpCidr6 && !matches!(net, IpNet::V6(_)) {
                    return Err(format!("IP-CIDR6 需要 IPv6 地址段: '{raw_pattern}'"));
                }
                compiled_net = Some(net);
                net.to_string()
            }
            RuleType::DstPort => {
                let range = parse_port_range(raw_pattern)
                    .ok_or_else(|| format!("无效的端口或端口范围 '{raw_pattern}'"))?;
                compiled_port = Some(range);
                raw_pattern.to_string()
            }
            RuleType::GeoIp => {
                let code = raw_pattern.to_ascii_uppercase();
                if !matches!(code.as_str(), "PRIVATE" | "LAN" | "CN") {
                    return Err(format!(
                        "当前内置 GEOIP 仅支持 PRIVATE、LAN、CN（收到 '{code}'）"
                    ));
                }
                code
            }
            RuleType::Match => unreachable!(),
        };

        let raw = if no_resolve {
            format!(
                "{},{},{},no-resolve",
                rule_type.as_clash_str(),
                pattern,
                target.display_name()
            )
        } else {
            format!(
                "{},{},{}",
                rule_type.as_clash_str(),
                pattern,
                target.display_name()
            )
        };

        Ok(Some(ClashRule {
            raw,
            rule_type,
            pattern,
            target,
            no_resolve,
            compiled_regex,
            compiled_net,
            compiled_port,
        }))
    }

    pub fn matches(&self, host: RouteHost<'_>, port: u16) -> bool {
        match self.rule_type {
            RuleType::Match => true,
            RuleType::DstPort => self
                .compiled_port
                .is_some_and(|(lo, hi)| port >= lo && port <= hi),
            RuleType::Domain => match host {
                RouteHost::Domain(name) => name.trim_end_matches('.').eq_ignore_ascii_case(&self.pattern),
                RouteHost::Ip(_) => false,
            },
            RuleType::DomainSuffix => match host {
                RouteHost::Domain(name) => {
                    let lower = name.trim_end_matches('.').to_ascii_lowercase();
                    lower == self.pattern || lower.ends_with(&format!(".{}", self.pattern))
                }
                RouteHost::Ip(_) => false,
            },
            RuleType::DomainKeyword => match host {
                RouteHost::Domain(name) => name.to_ascii_lowercase().contains(&self.pattern),
                RouteHost::Ip(_) => false,
            },
            RuleType::DomainRegex => match host {
                RouteHost::Domain(name) => self
                    .compiled_regex
                    .as_ref()
                    .is_some_and(|re| re.is_match(name)),
                RouteHost::Ip(_) => false,
            },
            RuleType::IpCidr | RuleType::IpCidr6 => match host {
                RouteHost::Ip(ip) => {
                    let ip = match ip {
                        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
                        other => other,
                    };
                    self.compiled_net.is_some_and(|net| net.contains(&ip))
                }
                RouteHost::Domain(_) => false,
            },
            RuleType::GeoIp => match (self.pattern.as_str(), host) {
                ("PRIVATE" | "LAN", RouteHost::Ip(ip)) => is_private_ip(ip),
                ("PRIVATE" | "LAN", RouteHost::Domain(name)) => {
                    name.eq_ignore_ascii_case("localhost") || name.to_ascii_lowercase().ends_with(".local")
                }
                ("CN", RouteHost::Ip(ip)) => is_cn_ip(ip),
                _ => false,
            },
        }
    }

    pub fn is_domain_rule(&self) -> bool {
        matches!(
            self.rule_type,
            RuleType::Domain
                | RuleType::DomainSuffix
                | RuleType::DomainKeyword
                | RuleType::DomainRegex
        )
    }
}

#[derive(Debug, Clone)]
pub struct RouteTable {
    rules: Vec<ClashRule>,
    default_target: RouteTarget,
}

impl Default for RouteTable {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            default_target: RouteTarget::Direct,
        }
    }
}

impl RouteTable {
    pub fn from_rules(lines: &[String], default_target: RouteTarget) -> (Self, Vec<RuleParseError>) {
        let mut rules = Vec::new();
        let mut errors = Vec::new();
        for (idx, line) in lines.iter().enumerate() {
            match ClashRule::parse(line) {
                Ok(Some(rule)) => rules.push(rule),
                Ok(None) => {}
                Err(message) => errors.push(RuleParseError {
                    line: idx + 1,
                    text: line.clone(),
                    message,
                }),
            }
        }
        (
            Self {
                rules,
                default_target,
            },
            errors,
        )
    }

    pub fn rules(&self) -> &[ClashRule] {
        &self.rules
    }

    pub fn default_target(&self) -> &RouteTarget {
        &self.default_target
    }

    pub fn raw_lines(&self) -> Vec<String> {
        self.rules.iter().map(|r| r.raw.clone()).collect()
    }

    pub fn has_domain_rules(&self) -> bool {
        self.rules.iter().any(ClashRule::is_domain_rule)
    }

    pub fn decide(&self, host: RouteHost<'_>, port: u16) -> RouteDecision {
        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.matches(host, port) {
                return RouteDecision {
                    target: rule.target.clone(),
                    matched_rule_index: Some(idx),
                    matched_rule: Some(rule.raw.clone()),
                };
            }
        }
        RouteDecision {
            target: self.default_target.clone(),
            matched_rule_index: None,
            matched_rule: None,
        }
    }

    /// Decide using an optional sniffed hostname (TLS SNI / HTTP Host) alongside the original target.
    pub fn decide_with_sniff(
        &self,
        target: RouteHost<'_>,
        sniffed: Option<&str>,
        port: u16,
    ) -> RouteDecision {
        if let Some(name) = sniffed {
            let by_name = self.decide(RouteHost::Domain(name), port);
            if by_name.matched_rule_index.is_some() {
                return by_name;
            }
        }
        self.decide(target, port)
    }
}

pub fn parse_clash_text(text: &str, default_target: RouteTarget) -> (RouteTable, Vec<RuleParseError>) {
    let lines: Vec<String> = text.lines().map(ToString::to_string).collect();
    // Skip a top-level `rules:` header if someone pastes directly from a Clash YAML snippet.
    let filtered: Vec<String> = lines
        .into_iter()
        .filter(|l| !l.trim().eq_ignore_ascii_case("rules:"))
        .collect();
    RouteTable::from_rules(&filtered, default_target)
}

pub fn validate_rule(line: &str) -> Result<ClashRule, String> {
    match ClashRule::parse(line)? {
        Some(rule) => Ok(rule),
        None => Err("规则不能为空或注释".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_supported_clash_rule_types() {
        let lines = vec![
            "# comment".into(),
            "- DOMAIN,api.example.com,UR-US".into(),
            "DOMAIN-SUFFIX,openai.com,UR-US".into(),
            "DOMAIN-KEYWORD,google,WARP".into(),
            r"DOMAIN-REGEX,^ad[0-9]+\.example\.org$,REJECT".into(),
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".into(),
            "IP-CIDR6,fd00::/8,DIRECT".into(),
            "DST-PORT,8080-8090,WARP".into(),
            "GEOIP,PRIVATE,DIRECT".into(),
            "GEOIP,CN,DIRECT".into(),
            "MATCH,WARP".into(),
        ];
        let (table, errors) = RouteTable::from_rules(&lines, RouteTarget::Direct);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert_eq!(table.rules().len(), 10);

        assert_eq!(
            table.decide(RouteHost::Domain("api.example.com"), 443).target,
            RouteTarget::Core("UR-US".into())
        );
        assert_eq!(
            table.decide(RouteHost::Domain("chat.openai.com"), 443).target,
            RouteTarget::Core("UR-US".into())
        );
        assert_eq!(
            table.decide(RouteHost::Domain("mail.google.com"), 443).target,
            RouteTarget::Core("WARP".into())
        );
        assert_eq!(
            table.decide(RouteHost::Domain("ad12.example.org"), 443).target,
            RouteTarget::Reject
        );
        assert_eq!(
            table
                .decide(RouteHost::Ip("10.2.3.4".parse().unwrap()), 443)
                .target,
            RouteTarget::Direct
        );
        assert_eq!(
            table
                .decide(RouteHost::Ip("fd12::1".parse().unwrap()), 443)
                .target,
            RouteTarget::Direct
        );
        assert_eq!(
            table.decide(RouteHost::Domain("dev.localtest"), 8085).target,
            RouteTarget::Core("WARP".into())
        );
        assert_eq!(
            table
                .decide(RouteHost::Ip("192.168.1.1".parse().unwrap()), 80)
                .target,
            RouteTarget::Direct
        );
        assert_eq!(
            table
                .decide(RouteHost::Ip("114.114.114.114".parse().unwrap()), 53)
                .target,
            RouteTarget::Direct
        );
        assert_eq!(
            table.decide(RouteHost::Domain("unlisted.net"), 443).target,
            RouteTarget::Core("WARP".into())
        );
    }

    #[test]
    fn first_matching_rule_wins() {
        let lines = vec![
            "DOMAIN,special.openai.com,DIRECT".into(),
            "DOMAIN-SUFFIX,openai.com,UR-US".into(),
            "MATCH,WARP".into(),
        ];
        let (table, errors) = RouteTable::from_rules(&lines, RouteTarget::Direct);
        assert!(errors.is_empty());

        let d = table.decide(RouteHost::Domain("special.openai.com"), 443);
        assert_eq!(d.target, RouteTarget::Direct);
        assert_eq!(d.matched_rule_index, Some(0));

        let d2 = table.decide(RouteHost::Domain("chat.openai.com"), 443);
        assert_eq!(d2.target, RouteTarget::Core("UR-US".into()));
        assert_eq!(d2.matched_rule_index, Some(1));
    }

    #[test]
    fn reports_invalid_rules_with_line_numbers() {
        let text = "rules:\nDOMAIN-SUFFIX,ok.com,WARP\nBAD-TYPE,foo,BAR\nIP-CIDR,not-an-ip,DIRECT\nDOMAIN-REGEX,[bad,REJECT\n";
        let (table, errors) = parse_clash_text(text, RouteTarget::Direct);
        assert_eq!(table.rules().len(), 1);
        assert_eq!(errors.len(), 3);
        assert_eq!(errors[0].line, 2);
        assert_eq!(errors[1].line, 3);
        assert_eq!(errors[2].line, 4);
    }

    #[test]
    fn decide_with_sniff_prefers_domain_match_over_ip_fallback() {
        let lines = vec![
            "DOMAIN-SUFFIX,chatgpt.com,UR-US".into(),
            "MATCH,WARP".into(),
        ];
        let (table, _) = RouteTable::from_rules(&lines, RouteTarget::Direct);
        let d = table.decide_with_sniff(
            RouteHost::Ip("104.18.32.47".parse().unwrap()),
            Some("chatgpt.com"),
            443,
        );
        assert_eq!(d.target, RouteTarget::Core("UR-US".into()));
        assert_eq!(d.matched_rule_index, Some(0));
    }
}
