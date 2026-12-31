use std::collections::HashSet;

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct MultiCoreConfig {
    pub listen: ListenConfig,
    pub sniff: bool,
    pub default_core: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<String>,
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
            state_dir: None,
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
                    urnetwork: Some(UrNetworkOptions {
                        country: Some("United States".to_string()),
                        ..Default::default()
                    }),
                    psiphon: None,
                },
            ],
            groups: vec![ProxyGroup {
                name: "AUTO".to_string(),
                group_type: GroupType::Fallback,
                proxies: vec!["WARP".to_string(), "UR-US".to_string()],
            }],
            rules: vec![
                "GEOIP,PRIVATE,DIRECT".to_string(),
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string(),
                "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string(),
                "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string(),
                "GEOIP,CN,DIRECT".to_string(),
                "DOMAIN-SUFFIX,openai.com,WARP".to_string(),
                "DOMAIN-SUFFIX,chatgpt.com,WARP".to_string(),
                "MATCH,WARP".to_string(),
            ],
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

pub fn presets() -> Vec<RulePreset> {
    vec![
        RulePreset {
            id: "smart-split".to_string(),
            name: "智能分流（推荐）".to_string(),
            description: "局域网与国内 IP 直连，AI 服务走 URNetwork（如已启用），其余走 WARP".to_string(),
            rules: vec![
                "GEOIP,PRIVATE,DIRECT".to_string(),
                "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string(),
                "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string(),
                "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string(),
                "DOMAIN-SUFFIX,openai.com,UR-US".to_string(),
                "DOMAIN-SUFFIX,chatgpt.com,UR-US".to_string(),
                "DOMAIN-SUFFIX,claude.ai,UR-US".to_string(),
                "DOMAIN-SUFFIX,anthropic.com,UR-US".to_string(),
                "GEOIP,CN,DIRECT".to_string(),
                "MATCH,WARP".to_string(),
            ],
        },
        RulePreset {
            id: "global-warp".to_string(),
            name: "全局 WARP".to_string(),
            description: "仅局域网直连，其余全部流量走 WARP".to_string(),
            rules: vec![
                "GEOIP,PRIVATE,DIRECT".to_string(),
                "MATCH,WARP".to_string(),
            ],
        },
        RulePreset {
            id: "global-urnetwork".to_string(),
            name: "全局 URNetwork".to_string(),
            description: "仅局域网直连，其余全部流量走 UR-US".to_string(),
            rules: vec![
                "GEOIP,PRIVATE,DIRECT".to_string(),
                "MATCH,UR-US".to_string(),
            ],
        },
        RulePreset {
            id: "dev-split".to_string(),
            name: "开发常用分流".to_string(),
            description: "GitHub/NPM/Docker/Google 走 WARP，AI 走 UR-US，广告关键字拦截，国内直连".to_string(),
            rules: vec![
                "GEOIP,PRIVATE,DIRECT".to_string(),
                "DOMAIN-KEYWORD,doubleclick,REJECT".to_string(),
                "DOMAIN-SUFFIX,openai.com,UR-US".to_string(),
                "DOMAIN-SUFFIX,chatgpt.com,UR-US".to_string(),
                "DOMAIN-SUFFIX,anthropic.com,UR-US".to_string(),
                "DOMAIN-SUFFIX,github.com,WARP".to_string(),
                "DOMAIN-SUFFIX,githubusercontent.com,WARP".to_string(),
                "DOMAIN-SUFFIX,npmjs.org,WARP".to_string(),
                "DOMAIN-SUFFIX,docker.io,WARP".to_string(),
                "DOMAIN-SUFFIX,google.com,WARP".to_string(),
                "GEOIP,CN,DIRECT".to_string(),
                "MATCH,AUTO".to_string(),
            ],
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
