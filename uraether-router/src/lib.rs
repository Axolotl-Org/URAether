pub mod api;
pub mod job;
pub mod router;
pub mod sniff;
pub mod supervisor;
pub mod tun;
pub mod upstream;
pub mod urnetwork;

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use uraether_config::{MultiCoreConfig, RouteHost, RuleParseError};

pub use supervisor::{
    BinaryPaths, ConnectionEntry, CoreSnapshot, EngineStatus, GroupSnapshot, LogEntry, Supervisor,
};
pub use urnetwork::{UrPoolSnapshot, UrWorkerSnapshot};

/// In-process running handle for the URAether outer router (used by the Tauri GUI).
pub struct RouterHandle {
    sup: Arc<Supervisor>,
    tasks: Vec<JoinHandle<()>>,
}

impl RouterHandle {
    pub async fn start(
        config_path: PathBuf,
        cfg: MultiCoreConfig,
        binaries: BinaryPaths,
        api_override: Option<SocketAddr>,
    ) -> Result<Self, String> {
        cfg.validate().map_err(|e| e.to_string())?;

        let socks_addr: SocketAddr = cfg
            .listen
            .socks
            .trim()
            .parse()
            .map_err(|_| format!("无效的 listen.socks '{}'", cfg.listen.socks))?;
        let http_addr: Option<SocketAddr> = match cfg
            .listen
            .http
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(raw.parse().map_err(|_| format!("无效的 listen.http '{raw}'"))?),
            None => None,
        };
        let api_addr: Option<SocketAddr> = match api_override {
            Some(a) => Some(a),
            None => match cfg
                .listen
                .api
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(raw.parse().map_err(|_| format!("无效的 listen.api '{raw}'"))?),
                None => None,
            },
        };

        let socks_listener = TcpListener::bind(socks_addr)
            .await
            .map_err(|e| format!("无法监听 SOCKS5 {socks_addr}: {e}"))?;
        let http_listener = match http_addr {
            Some(a) => Some(
                TcpListener::bind(a)
                    .await
                    .map_err(|e| format!("无法监听 HTTP {a}: {e}"))?,
            ),
            None => None,
        };
        let api_listener = match api_addr {
            Some(a) => Some(
                TcpListener::bind(a)
                    .await
                    .map_err(|e| format!("无法监听 Control API {a}: {e}"))?,
            ),
            None => None,
        };

        let sup = Supervisor::new(config_path, cfg, binaries);
        sup.logs.push(
            "info",
            "router",
            format!(
                "URAether 外层路由已启动: socks={socks_addr}, http={}, api={}",
                http_addr.map_or("off".to_string(), |a| a.to_string()),
                api_addr.map_or("off".to_string(), |a| a.to_string()),
            ),
        );

        sup.start_all().await;

        let mut tasks = Vec::new();
        tasks.push(sup.spawn_health_monitor());
        {
            let s = Arc::clone(&sup);
            tasks.push(tokio::spawn(async move {
                let _ = router::serve_socks(socks_listener, s).await;
            }));
        }
        if let Some(l) = http_listener {
            let s = Arc::clone(&sup);
            tasks.push(tokio::spawn(async move {
                let _ = router::serve_http(l, s).await;
            }));
        }
        if let Some(l) = api_listener {
            let s = Arc::clone(&sup);
            tasks.push(tokio::spawn(async move {
                let _ = api::serve_api(l, s).await;
            }));
        }

        if sup.config.read().unwrap().tun.enabled {
            if let Err(err) = sup.set_tun_enabled(true).await {
                sup.logs.push(
                    "warn",
                    "tun",
                    format!("自动启动 TUN 模式失败（SOCKS5/HTTP 仍正常运行）: {err}"),
                );
            }
        }

        Ok(Self { sup, tasks })
    }

    pub fn supervisor(&self) -> Arc<Supervisor> {
        Arc::clone(&self.sup)
    }

    pub async fn set_tun_enabled(&self, enable: bool) -> Result<EngineStatus, String> {
        self.sup.set_tun_enabled(enable).await
    }

    pub fn status(&self) -> EngineStatus {
        self.sup.snapshot_status()
    }

    pub fn cores(&self) -> Vec<CoreSnapshot> {
        self.sup.snapshots_cores()
    }

    pub fn groups(&self) -> Vec<GroupSnapshot> {
        self.sup.snapshots_groups()
    }

    pub fn logs(&self, since: u64, limit: usize) -> Vec<LogEntry> {
        self.sup.logs.query(since, limit)
    }

    pub fn connections(&self, since: u64, limit: usize) -> (Vec<ConnectionEntry>, u64) {
        self.sup.connections.query(since, limit)
    }

    pub fn clear_connections(&self) {
        self.sup.connections.clear();
    }

    pub fn rules(&self) -> (Vec<String>, String) {
        let t = self.sup.route_table.read().unwrap();
        (t.raw_lines(), t.default_target().display_name().to_string())
    }

    pub fn update_rules(
        &self,
        rules: Vec<String>,
        default_core: Option<String>,
    ) -> Result<usize, Vec<RuleParseError>> {
        self.sup.update_rules(rules, default_core)
    }

    pub fn apply_config(&self, cfg: MultiCoreConfig) {
        self.sup.apply_config(cfg);
    }

    pub fn notify_geodata_updated(&self) {
        self.sup.notify_geodata_updated();
    }

    pub fn test_rule(&self, host: &str, port: u16) -> serde_json::Value {
        let trimmed = host.trim();
        let route_host = match trimmed.parse::<IpAddr>() {
            Ok(ip) => RouteHost::Ip(ip),
            Err(_) => RouteHost::Domain(trimmed),
        };
        let decision = self.sup.route_table.read().unwrap().decide(route_host, port);
        let (target, resolved) = self.sup.resolve_target_action(&decision.target);
        serde_json::json!({
            "host": trimmed,
            "port": port,
            "target": target.display_name(),
            "resolved": resolved,
            "matched_rule_index": decision.matched_rule_index,
            "matched_rule": decision.matched_rule,
        })
    }

    pub async fn restart_core(&self, name: &str) -> Result<(), String> {
        self.sup.restart_core(name).await
    }

    pub fn rotate_core(&self, name: &str) -> Result<String, String> {
        self.sup.rotate_core(name)
    }

    pub fn select_group(&self, group: &str, member: &str) -> Result<(), String> {
        self.sup.select_group_member(group, member)
    }

    pub fn stop(&mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
        self.sup.shutdown();
    }
}

impl Drop for RouterHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn check_config(config_path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(config_path)
        .map_err(|e| format!("无法读取配置文件 {}: {e}", config_path.display()))?;
    let cfg = MultiCoreConfig::from_yaml_str(&text).map_err(|e| e.to_string())?;
    Ok(format!(
        "Config OK: {} core(s), {} group(s), {} rule(s) (socks={}, http={}, api={})",
        cfg.cores.len(),
        cfg.groups.len(),
        cfg.rules.len(),
        cfg.listen.socks,
        cfg.listen.http.as_deref().unwrap_or("off"),
        cfg.listen.api.as_deref().unwrap_or("off"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use upstream::Upstream;

    async fn spawn_tagged_mock_socks(tag: &'static str) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut cli, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    if cli.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    if cli.write_all(&[0x05, 0x00]).await.is_err() {
                        return;
                    }
                    let mut head = [0u8; 4];
                    if cli.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    match head[3] {
                        0x01 => {
                            let mut b = [0u8; 6];
                            if cli.read_exact(&mut b).await.is_err() {
                                return;
                            }
                        }
                        0x03 => {
                            let mut l = [0u8; 1];
                            if cli.read_exact(&mut l).await.is_err() {
                                return;
                            }
                            let mut b = vec![0u8; l[0] as usize + 2];
                            if cli.read_exact(&mut b).await.is_err() {
                                return;
                            }
                        }
                        _ => return,
                    }
                    let _ = cli
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    let _ = cli.write_all(tag.as_bytes()).await;
                    let _ = cli.flush().await;
                });
            }
        });
        (addr, handle)
    }

    async fn socks_domain_get_tag(proxy: SocketAddr, domain: &str, port: u16) -> Result<String, String> {
        let mut s = TcpStream::connect(proxy).await.map_err(|e| e.to_string())?;
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();

        let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        req.extend_from_slice(domain.as_bytes());
        req.extend_from_slice(&port.to_be_bytes());
        s.write_all(&req).await.unwrap();

        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        if rep[1] != 0x00 {
            return Err(format!("rejected:{}", rep[1]));
        }
        let mut out = vec![0u8; 32];
        let n = s.read(&mut out).await.unwrap();
        Ok(String::from_utf8_lossy(&out[..n]).to_string())
    }

    #[tokio::test]
    async fn outer_router_routes_socks_http_reject_direct_and_hot_reloads() {
        let (addr_a, mock_a) = spawn_tagged_mock_socks("CORE-A").await;
        let (addr_b, mock_b) = spawn_tagged_mock_socks("CORE-B").await;

        let echo_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_l.local_addr().unwrap();
        let echo_t = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_l.accept().await {
                let mut buf = [0u8; 16];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let tmp_cfg = std::env::temp_dir().join(format!("uraether-outer-test-{}.yaml", std::process::id()));
        let cfg = MultiCoreConfig {
            rules: vec![
                "DOMAIN-SUFFIX,alpha.test,A".to_string(),
                "DOMAIN-SUFFIX,beta.test,B".to_string(),
                "DOMAIN-KEYWORD,blocked,REJECT".to_string(),
                "GEOIP,PRIVATE,DIRECT".to_string(),
                "MATCH,A".to_string(),
            ],
            ..MultiCoreConfig::default_template()
        };
        let sup = Supervisor::new(tmp_cfg.clone(), cfg, BinaryPaths::default());
        sup.register_mock_core("A", Upstream::parse(&format!("socks5://{addr_a}")).unwrap());
        sup.register_mock_core("B", Upstream::parse(&format!("socks5://{addr_b}")).unwrap());

        let socks_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_l.local_addr().unwrap();
        let http_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_l.local_addr().unwrap();
        let api_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = api_l.local_addr().unwrap();

        let t_socks = tokio::spawn(router::serve_socks(socks_l, Arc::clone(&sup)));
        let t_http = tokio::spawn(router::serve_http(http_l, Arc::clone(&sup)));
        let t_api = tokio::spawn(api::serve_api(api_l, Arc::clone(&sup)));

        assert_eq!(socks_domain_get_tag(socks_addr, "x.alpha.test", 443).await.unwrap(), "CORE-A");
        assert_eq!(socks_domain_get_tag(socks_addr, "y.beta.test", 443).await.unwrap(), "CORE-B");
        assert_eq!(socks_domain_get_tag(socks_addr, "other.test", 443).await.unwrap(), "CORE-A");
        assert!(socks_domain_get_tag(socks_addr, "my.blocked.site", 443).await.unwrap_err().contains("rejected:2"));

        // DIRECT echo
        let mut s = TcpStream::connect(socks_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        let IpAddr::V4(v4) = echo_addr.ip() else { panic!() };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&v4.octets());
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        s.write_all(b"hi").await.unwrap();
        let mut got = [0u8; 2];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hi");

        // HTTP CONNECT
        let mut hc = TcpStream::connect(http_addr).await.unwrap();
        hc.write_all(b"CONNECT z.beta.test:443 HTTP/1.1\r\nHost: z.beta.test:443\r\n\r\n")
            .await
            .unwrap();
        let mut hbuf = vec![0u8; 128];
        let hn = hc.read(&mut hbuf).await.unwrap();
        let htxt = String::from_utf8_lossy(&hbuf[..hn]);
        assert!(htxt.contains("200 Connection established"));

        // Control API hot-reload
        let body = serde_json::json!({
            "rules": ["DOMAIN-SUFFIX,alpha.test,B", "MATCH,A"]
        })
        .to_string();
        let mut ac = TcpStream::connect(api_addr).await.unwrap();
        ac.write_all(
            format!(
                "PUT /api/rules HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut aresp = String::new();
        ac.read_to_string(&mut aresp).await.unwrap();
        assert!(aresp.contains("200 OK"), "{aresp}");

        assert_eq!(socks_domain_get_tag(socks_addr, "x.alpha.test", 443).await.unwrap(), "CORE-B");

        let _ = std::fs::remove_file(&tmp_cfg);
        t_socks.abort();
        t_http.abort();
        t_api.abort();
        mock_a.abort();
        mock_b.abort();
        echo_t.abort();
        let _ = Ipv4Addr::LOCALHOST;
    }

    #[tokio::test]
    async fn hot_reload_closes_active_tcp_relay_and_clears_dns_cache() {
        let hold_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hold_addr = hold_l.local_addr().unwrap();
        let hold_t = tokio::spawn(async move {
            while let Ok((mut cli, _)) = hold_l.accept().await {
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    if cli.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    let _ = cli.write_all(&[0x05, 0x00]).await;
                    let mut head = [0u8; 4];
                    if cli.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    if head[3] == 0x03 {
                        let mut l = [0u8; 1];
                        if cli.read_exact(&mut l).await.is_err() {
                            return;
                        }
                        let mut b = vec![0u8; l[0] as usize + 2];
                        if cli.read_exact(&mut b).await.is_err() {
                            return;
                        }
                    } else {
                        let mut b = [0u8; 6];
                        if cli.read_exact(&mut b).await.is_err() {
                            return;
                        }
                    }
                    let _ = cli
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    // Keep the upstream connection open until client disconnects.
                    let mut sink = [0u8; 64];
                    while let Ok(n) = cli.read(&mut sink).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        });
        let (addr_b, mock_b) = spawn_tagged_mock_socks("NEW-CORE").await;

        let tmp_cfg = std::env::temp_dir().join(format!("uraether-hotreload-test-{}.yaml", std::process::id()));
        let cfg = MultiCoreConfig {
            rules: vec!["DOMAIN-SUFFIX,stream.test,A".to_string(), "MATCH,A".to_string()],
            ..MultiCoreConfig::default_template()
        };
        let sup = Supervisor::new(tmp_cfg.clone(), cfg, BinaryPaths::default());
        sup.register_mock_core("A", Upstream::parse(&format!("socks5://{hold_addr}")).unwrap());
        sup.register_mock_core("B", Upstream::parse(&format!("socks5://{addr_b}")).unwrap());
        sup.dns_cache
            .insert("1.2.3.4".parse().unwrap(), "cached.test".to_string(), 300);
        assert_eq!(
            sup.dns_cache.lookup("1.2.3.4".parse().unwrap()).as_deref(),
            Some("cached.test")
        );

        let socks_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_l.local_addr().unwrap();
        let t_socks = tokio::spawn(router::serve_socks(socks_l, Arc::clone(&sup)));

        // Open a long-lived connection routed to A.
        let mut s = TcpStream::connect(socks_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        let dom = b"app.stream.test";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
        req.extend_from_slice(dom);
        req.extend_from_slice(&443u16.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        // Give relay loop a moment to enter select!.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Hot-reload rules to B.
        let updated = sup.update_rules(
            vec!["DOMAIN-SUFFIX,stream.test,B".to_string(), "MATCH,B".to_string()],
            None,
        );
        assert_eq!(updated.unwrap(), 2);

        // DNS cache should be cleared immediately.
        assert!(sup.dns_cache.lookup("1.2.3.4".parse().unwrap()).is_none());

        // Existing long-lived relay should close promptly (EOF / error).
        let mut buf = [0u8; 16];
        let closed = tokio::time::timeout(std::time::Duration::from_secs(2), s.read(&mut buf))
            .await
            .expect("relay did not close after hot-reload");
        assert!(matches!(closed, Ok(0) | Err(_)), "expected EOF/err, got {closed:?}");

        // Next connection must immediately hit the new core B.
        assert_eq!(
            socks_domain_get_tag(socks_addr, "app.stream.test", 443)
                .await
                .unwrap(),
            "NEW-CORE"
        );

        let _ = std::fs::remove_file(&tmp_cfg);
        t_socks.abort();
        hold_t.abort();
        mock_b.abort();
    }

    #[tokio::test]
    async fn socks_lazy_resolves_domain_for_ip_cidr_without_no_resolve() {
        let echo_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_l.local_addr().unwrap();
        let echo_t = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_l.accept().await {
                let mut buf = [0u8; 16];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });
        let (addr_proxy, mock_proxy) = spawn_tagged_mock_socks("SHOULD-NOT-HIT").await;

        let tmp_cfg = std::env::temp_dir().join(format!("uraether-resolve-test-{}.yaml", std::process::id()));
        let cfg = MultiCoreConfig {
            rules: vec![
                "IP-CIDR,127.0.0.0/8,DIRECT".to_string(),
                "MATCH,P".to_string(),
            ],
            ..MultiCoreConfig::default_template()
        };
        let sup = Supervisor::new(tmp_cfg.clone(), cfg, BinaryPaths::default());
        sup.register_mock_core("P", Upstream::parse(&format!("socks5://{addr_proxy}")).unwrap());

        let socks_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_l.local_addr().unwrap();
        let t_socks = tokio::spawn(router::serve_socks(socks_l, Arc::clone(&sup)));

        // Connect using domain "localhost" — without no-resolve, IP-CIDR,127.0.0.0/8 must match DIRECT.
        let mut s = TcpStream::connect(socks_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        let dom = b"localhost";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, dom.len() as u8];
        req.extend_from_slice(dom);
        req.extend_from_slice(&echo_addr.port().to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        s.write_all(b"ok").await.unwrap();
        let mut got = [0u8; 2];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ok");

        let _ = std::fs::remove_file(&tmp_cfg);
        t_socks.abort();
        mock_proxy.abort();
        echo_t.abort();
    }

    #[tokio::test]
    async fn sole_enabled_core_auto_routes_other_core_rules() {
        let (addr_warp, mock_warp) = spawn_tagged_mock_socks("WARP-ONLY").await;
        let tmp_cfg = std::env::temp_dir().join(format!(
            "uraether-sole-warp-test-{}.yaml",
            std::process::id()
        ));

        let mut cfg = MultiCoreConfig::default_template();
        cfg.cores[0].enabled = true; // WARP
        cfg.cores[1].enabled = false; // UR-US
        cfg.rules = vec![
            "DOMAIN-SUFFIX,ai.test,UR-US".to_string(),
            "DOMAIN-SUFFIX,blocked.test,REJECT".to_string(),
            "GEOIP,PRIVATE,DIRECT".to_string(),
            "MATCH,WARP".to_string(),
        ];

        let sup = Supervisor::new(tmp_cfg.clone(), cfg, BinaryPaths::default());
        sup.cores
            .read()
            .unwrap()
            .get("WARP")
            .unwrap()
            .upstream
            .write()
            .unwrap()
            .replace(Upstream::parse(&format!("socks5://{addr_warp}")).unwrap());

        assert_eq!(
            sup.resolve_target("UR-US").map(|b| b.name),
            Some("WARP".to_string())
        );
        assert_eq!(
            sup.resolve_target("WARP").map(|b| b.name),
            Some("WARP".to_string())
        );
        assert_eq!(
            sup.resolve_target("AUTO").map(|b| b.name),
            Some("WARP".to_string())
        );

        let socks_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_l.local_addr().unwrap();
        let t_socks = tokio::spawn(router::serve_socks(socks_l, Arc::clone(&sup)));

        assert_eq!(
            socks_domain_get_tag(socks_addr, "chat.ai.test", 443)
                .await
                .unwrap(),
            "WARP-ONLY"
        );
        assert!(socks_domain_get_tag(socks_addr, "x.blocked.test", 443)
            .await
            .unwrap_err()
            .contains("rejected:2"));

        let _ = std::fs::remove_file(&tmp_cfg);
        t_socks.abort();
        mock_warp.abort();
    }

    #[tokio::test]
    async fn sole_enabled_ur_us_auto_routes_warp_and_two_enabled_stay_separate() {
        let (addr_warp, mock_warp) = spawn_tagged_mock_socks("WARP").await;
        let (addr_ur, mock_ur) = spawn_tagged_mock_socks("UR-US").await;
        let tmp_cfg = std::env::temp_dir().join(format!(
            "uraether-sole-ur-test-{}.yaml",
            std::process::id()
        ));

        // Case 1: Only UR-US enabled -> WARP rules route to UR-US.
        let mut cfg1 = MultiCoreConfig::default_template();
        cfg1.cores[0].enabled = false; // WARP
        cfg1.cores[1].enabled = true; // UR-US
        let sup1 = Supervisor::new(tmp_cfg.clone(), cfg1, BinaryPaths::default());
        sup1.cores
            .read()
            .unwrap()
            .get("UR-US")
            .unwrap()
            .upstream
            .write()
            .unwrap()
            .replace(Upstream::parse(&format!("socks5://{addr_ur}")).unwrap());
        assert_eq!(
            sup1.resolve_target("WARP").map(|b| b.name),
            Some("UR-US".to_string())
        );

        // Case 2: Both enabled -> strict routing to each core.
        let mut cfg2 = MultiCoreConfig::default_template();
        cfg2.cores[0].enabled = true;
        cfg2.cores[1].enabled = true;
        let sup2 = Supervisor::new(tmp_cfg.clone(), cfg2, BinaryPaths::default());
        sup2.cores
            .read()
            .unwrap()
            .get("WARP")
            .unwrap()
            .upstream
            .write()
            .unwrap()
            .replace(Upstream::parse(&format!("socks5://{addr_warp}")).unwrap());
        sup2.cores
            .read()
            .unwrap()
            .get("UR-US")
            .unwrap()
            .upstream
            .write()
            .unwrap()
            .replace(Upstream::parse(&format!("socks5://{addr_ur}")).unwrap());
        assert_eq!(
            sup2.resolve_target("WARP").map(|b| b.name),
            Some("WARP".to_string())
        );
        assert_eq!(
            sup2.resolve_target("UR-US").map(|b| b.name),
            Some("UR-US".to_string())
        );

        let _ = std::fs::remove_file(&tmp_cfg);
        mock_warp.abort();
        mock_ur.abort();
    }
}
