pub mod api;
pub mod job;
pub mod router;
pub mod supervisor;

use std::net::SocketAddr;
use std::path::Path;

use uraether_config::MultiCoreConfig;

use crate::error::{AetherError, Result};
use crate::multicore::supervisor::Supervisor;

pub fn check_config(config_path: &Path) -> Result<()> {
    let text = std::fs::read_to_string(config_path).map_err(|e| {
        AetherError::Other(format!(
            "cannot read multi-core config {}: {e}",
            config_path.display()
        ))
    })?;
    let cfg = MultiCoreConfig::from_yaml_str(&text)
        .map_err(|e| AetherError::Other(e.to_string()))?;
    println!(
        "Config OK: {} core(s), {} group(s), {} rule(s) (socks={}, http={}, api={})",
        cfg.cores.len(),
        cfg.groups.len(),
        cfg.rules.len(),
        cfg.listen.socks,
        cfg.listen.http.as_deref().unwrap_or("off"),
        cfg.listen.api.as_deref().unwrap_or("off"),
    );
    Ok(())
}

pub async fn run_multicore(config_path: &Path, api_override: Option<SocketAddr>) -> Result<()> {
    let text = std::fs::read_to_string(config_path).map_err(|e| {
        AetherError::Other(format!(
            "cannot read multi-core config {}: {e}",
            config_path.display()
        ))
    })?;
    let cfg = MultiCoreConfig::from_yaml_str(&text)
        .map_err(|e| AetherError::Other(e.to_string()))?;

    let socks_addr: SocketAddr = cfg
        .listen
        .socks
        .trim()
        .parse()
        .map_err(|_| AetherError::Other(format!("invalid listen.socks '{}'", cfg.listen.socks)))?;
    let http_addr: Option<SocketAddr> = match cfg
        .listen
        .http
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            raw.parse()
                .map_err(|_| AetherError::Other(format!("invalid listen.http '{raw}'")))?,
        ),
        None => None,
    };
    let api_addr: Option<SocketAddr> = match api_override {
        Some(addr) => Some(addr),
        None => match cfg
            .listen
            .api
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(
                raw.parse()
                    .map_err(|_| AetherError::Other(format!("invalid listen.api '{raw}'")))?,
            ),
            None => None,
        },
    };

    let socks_listener =
        crate::socks::bind_listener("multicore socks5", socks_addr, "listen.socks").await?;
    let http_listener = match http_addr {
        Some(addr) => Some(
            crate::socks::bind_listener("multicore http", addr, "listen.http").await?,
        ),
        None => None,
    };
    let api_listener = match api_addr {
        Some(addr) => Some(
            crate::socks::bind_listener("multicore api", addr, "--api-bind").await?,
        ),
        None => None,
    };

    let sup = Supervisor::new(config_path.to_path_buf(), cfg);
    sup.logs.push(
        "info",
        "multicore",
        format!(
            "URAether 多核心模式启动: socks={socks_addr}, http={}, api={}",
            http_addr.map_or("off".to_string(), |a| a.to_string()),
            api_addr.map_or("off".to_string(), |a| a.to_string()),
        ),
    );
    log::info!("[+] multicore mode listening on socks={socks_addr}");

    sup.start_all().await;
    let health_task = sup.spawn_health_monitor();

    let socks_task = tokio::spawn(router::serve_socks(socks_listener, sup.clone()));
    let http_task = http_listener.map(|l| tokio::spawn(router::serve_http(l, sup.clone())));
    let api_task = api_listener.map(|l| tokio::spawn(api::serve_api(l, sup.clone())));

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    let outcome = tokio::select! {
        _ = &mut ctrl_c => {
            log::info!("[*] shutting down multicore orchestrator");
            Ok(())
        }
        res = socks_task => {
            match res {
                Ok(r) => r,
                Err(e) => Err(AetherError::Other(format!("socks router panicked: {e}"))),
            }
        }
    };

    health_task.abort();
    if let Some(t) = http_task {
        t.abort();
    }
    if let Some(t) = api_task {
        t.abort();
    }
    sup.shutdown();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use crate::upstream::Upstream;

    /// Starts a mock SOCKS5 proxy that replies with `tag:` + whatever bytes it receives,
    /// without actually connecting to the internet — perfect for deterministic routing tests.
    async fn spawn_tagged_mock_socks(tag: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut cli, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut greet = [0u8; 3];
                    if cli.read_exact(&mut greet).await.is_err() {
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

    async fn socks_domain_get_tag(proxy: SocketAddr, domain: &str, port: u16) -> Result<String> {
        let mut s = TcpStream::connect(proxy).await?;
        s.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await?;
        assert_eq!(g, [0x05, 0x00]);

        let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        req.extend_from_slice(domain.as_bytes());
        req.extend_from_slice(&port.to_be_bytes());
        s.write_all(&req).await?;

        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await?;
        if rep[1] != 0x00 {
            return Err(AetherError::Other(format!("rejected:{}", rep[1])));
        }
        let mut out = vec![0u8; 32];
        let n = s.read(&mut out).await?;
        Ok(String::from_utf8_lossy(&out[..n]).to_string())
    }

    #[tokio::test]
    async fn multicore_routes_socks_http_reject_direct_and_hot_reloads() {
        let (addr_a, mock_a) = spawn_tagged_mock_socks("CORE-A").await;
        let (addr_b, mock_b) = spawn_tagged_mock_socks("CORE-B").await;

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 16];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let tmp_cfg = std::env::temp_dir().join(format!(
            "uraether-test-{}.yaml",
            std::process::id()
        ));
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
        let sup = Supervisor::new(tmp_cfg.clone(), cfg);
        sup.register_mock_core("A", Upstream::parse(&format!("socks5://{addr_a}")).unwrap());
        sup.register_mock_core("B", Upstream::parse(&format!("socks5://{addr_b}")).unwrap());

        let socks_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_l.local_addr().unwrap();
        let http_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_l.local_addr().unwrap();
        let api_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = api_l.local_addr().unwrap();

        let t_socks = tokio::spawn(router::serve_socks(socks_l, sup.clone()));
        let t_http = tokio::spawn(router::serve_http(http_l, sup.clone()));
        let t_api = tokio::spawn(api::serve_api(api_l, sup.clone()));

        // SOCKS5 routing
        assert_eq!(socks_domain_get_tag(socks_addr, "x.alpha.test", 443).await.unwrap(), "CORE-A");
        assert_eq!(socks_domain_get_tag(socks_addr, "y.beta.test", 443).await.unwrap(), "CORE-B");
        assert_eq!(socks_domain_get_tag(socks_addr, "other.test", 443).await.unwrap(), "CORE-A");
        let rej = socks_domain_get_tag(socks_addr, "my.blocked.site", 443).await.unwrap_err();
        assert!(rej.to_string().contains("rejected:2"), "{rej}");

        // DIRECT routing to local echo server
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

        // HTTP CONNECT routing
        let mut hc = TcpStream::connect(http_addr).await.unwrap();
        hc.write_all(b"CONNECT z.beta.test:443 HTTP/1.1\r\nHost: z.beta.test:443\r\n\r\n")
            .await
            .unwrap();
        let mut hbuf = vec![0u8; 128];
        let hn = hc.read(&mut hbuf).await.unwrap();
        let htxt = String::from_utf8_lossy(&hbuf[..hn]);
        assert!(htxt.contains("200 Connection established"), "{htxt}");
        let tag_tail = if htxt.contains("CORE-B") {
            htxt.to_string()
        } else {
            let mut rest = vec![0u8; 32];
            let rn = hc.read(&mut rest).await.unwrap();
            String::from_utf8_lossy(&rest[..rn]).to_string()
        };
        assert!(tag_tail.contains("CORE-B"), "{tag_tail}");

        // Hot-reload rules via Control API PUT /api/rules (flip alpha.test -> B)
        let mut ac = TcpStream::connect(api_addr).await.unwrap();
        let body = serde_json::json!({
            "rules": [
                "DOMAIN-SUFFIX,alpha.test,B",
                "MATCH,A"
            ]
        })
        .to_string();
        let req_str = format!(
            "PUT /api/rules HTTP/1.1\r\nHost: {api_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        ac.write_all(req_str.as_bytes()).await.unwrap();
        let mut aresp = String::new();
        ac.read_to_string(&mut aresp).await.unwrap();
        assert!(aresp.contains("200 OK"), "{aresp}");

        // Verify hot-reloaded routing immediately switches alpha.test to CORE-B!
        assert_eq!(socks_domain_get_tag(socks_addr, "x.alpha.test", 443).await.unwrap(), "CORE-B");

        // Cleanup
        let _ = std::fs::remove_file(&tmp_cfg);
        t_socks.abort();
        t_http.abort();
        t_api.abort();
        mock_a.abort();
        mock_b.abort();
        echo_task.abort();
        let _ = IpAddr::V4(Ipv4Addr::LOCALHOST);
    }
}
