use std::collections::HashSet;
use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::rules::{RouteTable, RouteTarget};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("YAML 解析失败: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("配置校验失败: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ListenConfig {
    pub socks: String,
    pub http: Option<String>,
    pub api: Option<String>,
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self {
            socks: "127.0.0.1:1819".to_string(),
            http: Some("127.0.0.1:1820".to_string()),
            api: Some("127.0.0.1:1899".to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CoreKind {
    Masque,
    WireGuard,
    Gool,
    Mim,
    Psiphon,
    Tor,
    UrNetwork,
    Socks5,
    Http,
}

impl CoreKind {
    pub fn label(self) -> &'static str {
        match self {
            CoreKind::Masque => "MASQUE",
            CoreKind::WireGuard => "WireGuard",
            CoreKind::Gool => "Gool",
            CoreKind::Mim => "MiM",
            CoreKind::Psiphon => "Psiphon",
            CoreKind::Tor => "Tor",
            CoreKind::UrNetwork => "URNetwork",
            CoreKind::Socks5 => "SOCKS5",
            CoreKind::Http => "HTTP",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UrNetworkOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_auth: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socks_user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socks_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_size: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_workers: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotate_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_countries: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PsiphonOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoreProfile {
    pub name: String,
    pub kind: CoreKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urnetwork: Option<UrNetworkOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psiphon: Option<PsiphonOptions>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GroupType {
    Select,
    Fallback,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyGroup {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: GroupType,
    pub proxies: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeoDataConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geosite_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geosite_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TunConfig {
    pub enabled: bool,
    pub name: String,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_v6: Option<String>,
    pub mtu: u16,
    pub auto_route: bool,
    pub dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_routes: Vec<String>,
    pub dns_hijack: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wintun_dll: Option<String>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: "URAether".to_string(),
            address: "172.19.0.1/30".to_string(),
            address_v6: None,
            mtu: 1500,
            auto_route: true,
            dns: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            exclude_routes: Vec::new(),
            dns_hijack: true,
            wintun_dll: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct MultiCoreConfig {
    pub listen: ListenConfig,
    pub sniff: bool,
    pub default_core: String,
    #[serde(default)]
    pub tun: TunConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geodata: Option<GeoDataConfig>,
    pub cores: Vec<CoreProfile>,
    pub groups: Vec<ProxyGroup>,
    pub rules: Vec<String>,
}

impl Default for MultiCoreConfig {
    fn default() -> Self {
        Self::default_template()
    }
}

impl MultiCoreConfig {
    pub fn default_template() -> Self {
        Self {
            listen: ListenConfig::default(),
            sniff: true,
            default_core: "WARP".to_string(),
            tun: TunConfig::default(),
            state_dir: None,
            geodata: None,
            cores: vec![
                CoreProfile {
                    name: "WARP".to_string(),
                    kind: CoreKind::Masque,
                    enabled: true,
                    transport: Some("h3".to_string()),
                    ip_version: Some("v4".to_string()),
                    scan: Some("turbo".to_string()),
                    config_file: None,
                    url: None,
                    extra_args: vec![],
                    urnetwork: None,
                    psiphon: None,
                },
                CoreProfile {
                    name: "UR-US".to_string(),
                    kind: CoreKind::UrNetwork,
                    enabled: false,
                    transport: None,
                    ip_version: None,
                    scan: None,
                    config_file: None,
                    url: None,
                    extra_args: vec![],
                    urnetwork: Some(UrNetworkOptions::default()),
                    psiphon: None,
                },
            ],
            groups: vec![ProxyGroup {
                name: "AUTO".to_string(),
                group_type: GroupType::Fallback,
                proxies: vec!["WARP".to_string(), "UR-US".to_string()],
            }],
            rules: ai_ur_us_rules(),
        }
    }

    pub fn from_yaml_str(yaml: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_yaml::from_str(yaml)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn to_yaml_string(&self) -> Result<String, ConfigError> {
        Ok(serde_yaml::to_string(self)?)
    }

    pub fn route_table(&self) -> (RouteTable, Vec<crate::rules::RuleParseError>) {
        let default_target = if self.default_core.trim().is_empty() {
            RouteTarget::Direct
        } else {
            RouteTarget::parse(&self.default_core)
        };
        RouteTable::from_rules(&self.rules, default_target)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.listen.socks.trim().is_empty() {
            return Err(ConfigError::Validation("listen.socks 不能为空".to_string()));
        }

        let mut names = HashSet::new();
        let reserved = ["DIRECT", "REJECT", "BLOCK", "DROP"];

        for core in &self.cores {
            let name = core.name.trim();
            if name.is_empty() {
                return Err(ConfigError::Validation("核心名称不能为空".to_string()));
            }
            let upper = name.to_ascii_uppercase();
            if reserved.contains(&upper.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "核心名称 '{name}' 是保留字"
                )));
            }
            if !names.insert(upper) {
                return Err(ConfigError::Validation(format!("核心名称重复: '{name}'")));
            }
            if matches!(core.kind, CoreKind::Socks5 | CoreKind::Http)
                && core.url.as_deref().map(str::trim).unwrap_or("").is_empty()
            {
                return Err(ConfigError::Validation(format!(
                    "外部代理核心 '{name}' 必须填写 url"
                )));
            }
        }

        for group in &self.groups {
            let name = group.name.trim();
            if name.is_empty() {
                return Err(ConfigError::Validation("策略组名称不能为空".to_string()));
            }
            let upper = name.to_ascii_uppercase();
            if reserved.contains(&upper.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "策略组名称 '{name}' 是保留字"
                )));
            }
            if !names.insert(upper) {
                return Err(ConfigError::Validation(format!(
                    "策略组或核心名称重复: '{name}'"
                )));
            }
            if group.proxies.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "策略组 '{name}' 至少需要一个成员"
                )));
            }
        }

        let (_table, errors) = self.route_table();
        if let Some(err) = errors.first() {
            return Err(ConfigError::Validation(format!(
                "第 {} 行规则错误 ({}): {}",
                err.line, err.text, err.message
            )));
        }

        if self.tun.name.trim().is_empty() {
            return Err(ConfigError::Validation("tun.name 不能为空".to_string()));
        }
        match self.tun.address.trim().parse::<Ipv4Net>() {
            Ok(net) if (8..=30).contains(&net.prefix_len()) => {}
            Ok(net) => {
                return Err(ConfigError::Validation(format!(
                    "tun.address 前缀长度必须在 8..=30 之间，当前为 /{}",
                    net.prefix_len()
                )));
            }
            Err(_) => {
                return Err(ConfigError::Validation(format!(
                    "无效的 tun.address CIDR: '{}'",
                    self.tun.address
                )));
            }
        }
        if let Some(v6) = self
            .tun
            .address_v6
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if v6.parse::<Ipv6Net>().is_err() {
                return Err(ConfigError::Validation(format!(
                    "无效的 tun.address_v6 CIDR: '{v6}'"
                )));
            }
        }
        if self.tun.mtu < 576 {
            return Err(ConfigError::Validation(format!(
                "tun.mtu 必须在 576..=65535 之间，当前为 {}",
                self.tun.mtu
            )));
        }
        for dns in &self.tun.dns {
            if dns.trim().parse::<IpAddr>().is_err() {
                return Err(ConfigError::Validation(format!(
                    "无效的 tun.dns 地址: '{dns}'"
                )));
            }
        }
        for route in &self.tun.exclude_routes {
            if route.trim().parse::<IpNet>().is_err() {
                return Err(ConfigError::Validation(format!(
                    "无效的 tun.exclude_routes CIDR: '{route}'"
                )));
            }
        }

        Ok(())
    }

    pub fn target_names(&self) -> Vec<String> {
        let mut out: Vec<String> = vec!["DIRECT".to_string(), "REJECT".to_string()];
        for c in &self.cores {
            out.push(c.name.clone());
        }
        for g in &self.groups {
            out.push(g.name.clone());
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RulePreset {
    pub id: String,
    pub name: String,
    pub description: String,
    pub rules: Vec<String>,
}

pub fn ai_ur_us_rules() -> Vec<String> {
    vec![
        "GEOSITE,private,DIRECT".to_string(),
        "GEOIP,PRIVATE,DIRECT,no-resolve".to_string(),
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string(),
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string(),
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string(),
        "GEOSITE,anthropic,UR-US".to_string(),
        "DOMAIN-SUFFIX,claude.ai,UR-US".to_string(),
        "DOMAIN-SUFFIX,claude.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,anthropic.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,claudeusercontent.com,UR-US".to_string(),
        "GEOSITE,openai,UR-US".to_string(),
        "DOMAIN-SUFFIX,openai.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,chatgpt.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,oaistatic.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,oaiusercontent.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,sora.com,UR-US".to_string(),
        "GEOSITE,google-gemini,UR-US".to_string(),
        "DOMAIN-SUFFIX,gemini.google.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,aistudio.google.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,generativelanguage.googleapis.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,makersuite.google.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,deepmind.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,deepmind.google,UR-US".to_string(),
        "DOMAIN-SUFFIX,notebooklm.google.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,labs.google,UR-US".to_string(),
        "DOMAIN-SUFFIX,ai.google.dev,UR-US".to_string(),
        "DOMAIN-SUFFIX,jules.google.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,antigravity.google,UR-US".to_string(),
        "DOMAIN-SUFFIX,antigravity-pa.googleapis.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,cloudcode-pa.googleapis.com,UR-US".to_string(),
        "DOMAIN-KEYWORD,antigravity,UR-US".to_string(),
        "GEOSITE,category-ai-!cn,UR-US".to_string(),
        "DOMAIN-SUFFIX,perplexity.ai,UR-US".to_string(),
        "DOMAIN-SUFFIX,x.ai,UR-US".to_string(),
        "DOMAIN-SUFFIX,grok.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,cursor.sh,UR-US".to_string(),
        "DOMAIN-SUFFIX,cursor.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,copilot.microsoft.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,githubcopilot.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,poe.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,mistral.ai,UR-US".to_string(),
        "DOMAIN-SUFFIX,groq.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,midjourney.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,huggingface.co,UR-US".to_string(),
        "DOMAIN-SUFFIX,cohere.com,UR-US".to_string(),
        "DOMAIN-SUFFIX,together.ai,UR-US".to_string(),
        "DOMAIN-SUFFIX,openrouter.ai,UR-US".to_string(),
        "GEOSITE,cn,DIRECT".to_string(),
        "GEOIP,CN,DIRECT,no-resolve".to_string(),
        "MATCH,WARP".to_string(),
    ]
}

pub fn presets() -> Vec<RulePreset> {
    vec![
        RulePreset {
            id: "ai-ur-us".to_string(),
            name: "AI 专线分流（UR-US，默认）".to_string(),
            description: "主流 AI 平台（Claude / OpenAI / Gemini / Antigravity / Perplexity / xAI / Cursor 等）统一分流至 UR-US，国内与局域网直连，其余走 WARP".to_string(),
            rules: ai_ur_us_rules(),
        },
        RulePreset {
            id: "smart-split".to_string(),
            name: "智能分流（推荐）".to_string(),
            description: "局域网与国内流量（GEOSITE/GEOIP）直连，AI 服务走 UR-US，其余走 WARP".to_string(),
            rules: vec![
                "GEOSITE,private,DIRECT".to_string(),
                "GEOIP,PRIVATE,DIRECT,no-resolve".to_string(),
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string(),
                "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string(),
                "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string(),
                "GEOSITE,openai,UR-US".to_string(),
                "GEOSITE,anthropic,UR-US".to_string(),
                "GEOSITE,google-gemini,UR-US".to_string(),
                "GEOSITE,cn,DIRECT".to_string(),
                "GEOIP,CN,DIRECT,no-resolve".to_string(),
                "MATCH,WARP".to_string(),
            ],
        },
        RulePreset {
            id: "global-warp".to_string(),
            name: "全局 WARP".to_string(),
            description: "仅局域网直连，其余全部流量走 WARP".to_string(),
            rules: vec![
                "GEOSITE,private,DIRECT".to_string(),
                "GEOIP,PRIVATE,DIRECT,no-resolve".to_string(),
                "MATCH,WARP".to_string(),
            ],
        },
        RulePreset {
            id: "global-urnetwork".to_string(),
            name: "全局 URNetwork".to_string(),
            description: "仅局域网直连，其余全部流量走 UR-US".to_string(),
            rules: vec![
                "GEOSITE,private,DIRECT".to_string(),
                "GEOIP,PRIVATE,DIRECT,no-resolve".to_string(),
                "MATCH,UR-US".to_string(),
            ],
        },
        RulePreset {
            id: "dev-split".to_string(),
            name: "开发常用分流".to_string(),
            description: "GitHub/NPM/Docker/Google 走 WARP，AI 走 UR-US，广告拦截，国内直连".to_string(),
            rules: vec![
                "GEOSITE,private,DIRECT".to_string(),
                "GEOIP,PRIVATE,DIRECT,no-resolve".to_string(),
                "GEOSITE,category-ads-all,REJECT".to_string(),
                "DOMAIN-KEYWORD,doubleclick,REJECT".to_string(),
                "GEOSITE,category-ai-!cn,UR-US".to_string(),
                "DOMAIN-SUFFIX,openai.com,UR-US".to_string(),
                "DOMAIN-SUFFIX,chatgpt.com,UR-US".to_string(),
                "DOMAIN-SUFFIX,anthropic.com,UR-US".to_string(),
                "DOMAIN-SUFFIX,github.com,WARP".to_string(),
                "DOMAIN-SUFFIX,githubusercontent.com,WARP".to_string(),
                "DOMAIN-SUFFIX,npmjs.org,WARP".to_string(),
                "DOMAIN-SUFFIX,docker.io,WARP".to_string(),
                "DOMAIN-SUFFIX,google.com,WARP".to_string(),
                "GEOSITE,cn,DIRECT".to_string(),
                "GEOIP,CN,DIRECT,no-resolve".to_string(),
                "MATCH,AUTO".to_string(),
            ],
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_template_uses_ai_ur_us_rules() {
        let cfg = MultiCoreConfig::default_template();
        assert_eq!(cfg.rules, ai_ur_us_rules());
        let first_preset = presets().into_iter().next().expect("presets empty");
        assert_eq!(first_preset.id, "ai-ur-us");
        assert_eq!(first_preset.rules, ai_ur_us_rules());
    }

    #[test]
    fn default_template_roundtrips_yaml() {
        let cfg = MultiCoreConfig::default_template();
        let yaml = cfg.to_yaml_string().unwrap();
        let parsed = MultiCoreConfig::from_yaml_str(&yaml).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn rejects_duplicate_names_and_reserved_names() {
        let mut cfg = MultiCoreConfig::default_template();
        cfg.cores.push(CoreProfile {
            name: "warp".to_string(),
            kind: CoreKind::WireGuard,
            enabled: true,
            transport: None,
            ip_version: None,
            scan: None,
            config_file: None,
            url: None,
            extra_args: vec![],
            urnetwork: None,
            psiphon: None,
        });
        assert!(cfg.validate().is_err());

        let mut cfg2 = MultiCoreConfig::default_template();
        cfg2.cores[0].name = "DIRECT".to_string();
        assert!(cfg2.validate().is_err());
    }

    #[test]
    fn presets_contain_valid_rules() {
        for preset in presets() {
            let (table, errs) = RouteTable::from_rules(&preset.rules, RouteTarget::Direct);
            assert!(errs.is_empty(), "preset {} has errors: {errs:?}", preset.id);
            assert!(!table.rules().is_empty());
        }
    }

    #[test]
    fn ai_ur_us_preset_routes_mainstream_ai_sites() {
        let preset = presets()
            .into_iter()
            .find(|p| p.id == "ai-ur-us")
            .expect("ai-ur-us preset missing");
        let (table, errs) = RouteTable::from_rules(&preset.rules, RouteTarget::Direct);
        assert!(errs.is_empty());

        for host in [
            "claude.ai",
            "api.openai.com",
            "chatgpt.com",
            "gemini.google.com",
            "antigravity.google",
            "antigravity-pa.googleapis.com",
            "perplexity.ai",
            "grok.com",
        ] {
            let d = table.decide(crate::rules::RouteHost::Domain(host), 443);
            assert_eq!(
                d.target,
                RouteTarget::Core("UR-US".into()),
                "expected {host} to route to UR-US, got {:?}",
                d
            );
        }

        assert_eq!(
            table
                .decide(crate::rules::RouteHost::Domain("www.baidu.com"), 443)
                .target,
            RouteTarget::Direct
        );
        assert_eq!(
            table
                .decide(crate::rules::RouteHost::Ip("192.168.1.1".parse().unwrap()), 80)
                .target,
            RouteTarget::Direct
        );
        assert_eq!(
            table
                .decide(crate::rules::RouteHost::Ip("114.114.114.114".parse().unwrap()), 53)
                .target,
            RouteTarget::Direct
        );
    }

    #[test]
    fn tun_config_defaults_compat_and_validation() {
        // Legacy YAML without `tun` field should load with defaults.
        let legacy_yaml = r#"
listen:
  socks: "127.0.0.1:1819"
sniff: true
default_core: "DIRECT"
cores: []
groups: []
rules:
  - "MATCH,DIRECT"
"#;
        let parsed = MultiCoreConfig::from_yaml_str(legacy_yaml).unwrap();
        assert_eq!(parsed.tun, TunConfig::default());
        assert!(!parsed.tun.enabled);
        assert_eq!(parsed.tun.name, "URAether");
        assert_eq!(parsed.tun.address, "172.19.0.1/30");
        assert_eq!(parsed.tun.mtu, 1500);
        assert!(parsed.tun.auto_route);
        assert!(parsed.tun.dns_hijack);

        // Round-trip with custom TUN values.
        let mut cfg = MultiCoreConfig::default_template();
        cfg.tun.enabled = true;
        cfg.tun.address_v6 = Some("fdfe:dcba:9876::1/126".to_string());
        cfg.tun.exclude_routes = vec!["100.64.0.0/10".to_string()];
        let yaml = cfg.to_yaml_string().unwrap();
        let rt = MultiCoreConfig::from_yaml_str(&yaml).unwrap();
        assert_eq!(rt.tun, cfg.tun);

        // Reject invalid name.
        let mut bad = MultiCoreConfig::default_template();
        bad.tun.name = "  ".to_string();
        assert!(bad.validate().is_err());

        // Reject invalid address / prefix length.
        let mut bad = MultiCoreConfig::default_template();
        bad.tun.address = "not-a-cidr".to_string();
        assert!(bad.validate().is_err());
        bad.tun.address = "172.19.0.1/32".to_string();
        assert!(bad.validate().is_err());
        bad.tun.address = "172.19.0.1/7".to_string();
        assert!(bad.validate().is_err());

        // Reject invalid address_v6.
        let mut bad = MultiCoreConfig::default_template();
        bad.tun.address_v6 = Some("bad-v6".to_string());
        assert!(bad.validate().is_err());

        // Reject too-small MTU.
        let mut bad = MultiCoreConfig::default_template();
        bad.tun.mtu = 575;
        assert!(bad.validate().is_err());

        // Reject invalid DNS IP.
        let mut bad = MultiCoreConfig::default_template();
        bad.tun.dns = vec!["dns.google".to_string()];
        assert!(bad.validate().is_err());

        // Reject invalid exclude route.
        let mut bad = MultiCoreConfig::default_template();
        bad.tun.exclude_routes = vec!["999.0.0.0/8".to_string()];
        assert!(bad.validate().is_err());
    }

    #[test]
    fn urnetwork_pool_options_compat_and_roundtrip() {
        // Legacy YAML without pool fields should load cleanly with None defaults.
        let legacy_yaml = r#"
listen:
  socks: "127.0.0.1:1819"
sniff: true
default_core: "UR-US"
cores:
  - name: "UR-US"
    kind: urnetwork
    enabled: true
    urnetwork:
      country: "United States"
groups: []
rules:
  - "MATCH,UR-US"
"#;
        let parsed = MultiCoreConfig::from_yaml_str(legacy_yaml).unwrap();
        let u = parsed.cores[0].urnetwork.as_ref().unwrap();
        assert_eq!(u.country.as_deref(), Some("United States"));
        assert_eq!(u.pool_size, None);
        assert_eq!(u.active_workers, None);
        assert_eq!(u.probe_interval_secs, None);
        assert_eq!(u.rotate_interval_secs, None);
        assert_eq!(u.probe_url, None);
        assert_eq!(u.exclude_countries, None);

        // Default template leaves country unset (global auto mode).
        let tpl = MultiCoreConfig::default_template();
        let tpl_u = tpl.cores[1].urnetwork.as_ref().unwrap();
        assert_eq!(tpl_u.country, None);
        assert_eq!(tpl_u.region, None);
        assert_eq!(tpl_u.city, None);
        assert_eq!(tpl_u.provider_id, None);

        // Round-trip with custom pool fields.
        let mut cfg = MultiCoreConfig::default_template();
        cfg.cores[1].urnetwork = Some(UrNetworkOptions {
            jwt: Some("tok".to_string()),
            pool_size: Some(16),
            active_workers: Some(3),
            probe_interval_secs: Some(20),
            rotate_interval_secs: Some(300),
            probe_url: Some("http://cp.cloudflare.com/generate_204".to_string()),
            exclude_countries: Some(vec!["China".to_string(), "RU".to_string()]),
            ..Default::default()
        });
        let yaml = cfg.to_yaml_string().unwrap();
        let rt = MultiCoreConfig::from_yaml_str(&yaml).unwrap();
        assert_eq!(rt.cores[1].urnetwork, cfg.cores[1].urnetwork);
    }
}
