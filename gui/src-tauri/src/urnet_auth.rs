use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const DEFAULT_API_URL: &str = "https://api.bringyour.com";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UrnetPassphraseCreateResult {
    pub by_jwt: String,
    pub seedphrase: String,
    pub network_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UrnetPassphraseLoginResult {
    pub by_jwt: String,
}

fn normalize_api_url(raw: Option<&str>) -> Result<String, String> {
    let base = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_API_URL)
        .trim_end_matches('/');
    if !base.starts_with("https://") && !base.starts_with("http://") {
        return Err(format!("无效的 API 地址: '{base}'（需以 https:// 或 http:// 开头）"));
    }
    Ok(base.to_string())
}

fn build_client(proxy_url: Option<&str>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(15));
    if let Some(raw) = proxy_url.map(str::trim).filter(|s| !s.is_empty()) {
        let proxy = reqwest::Proxy::all(raw)
            .map_err(|e| format!("代理地址 '{raw}' 无效: {e}"))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|e| format!("创建 HTTP 客户端失败: {e}"))
}

fn extract_error_message(status: reqwest::StatusCode, body_text: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(body_text) {
        if let Some(msg) = val
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
        {
            return msg.to_string();
        }
    }
    let snippet: String = body_text.trim().chars().take(240).collect();
    if snippet.is_empty() {
        format!("请求失败 (HTTP {status})")
    } else {
        format!("请求失败 (HTTP {status}): {snippet}")
    }
}

fn validate_create_terms(terms: bool) -> Result<(), String> {
    if !terms {
        return Err("请先勾选同意 URNetwork 服务条款".to_string());
    }
    Ok(())
}

fn parse_create_result(val: &Value) -> Result<UrnetPassphraseCreateResult, String> {
    if let Some(err_msg) = val
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
    {
        return Err(err_msg.to_string());
    }

    let network = val.get("network");
    let by_jwt = network
        .and_then(|n| n.get("by_jwt"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("服务端未返回 network.by_jwt: {val}"))?
        .to_string();

    let seedphrase = val
        .get("seedphrase")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("服务端未返回 seedphrase: {val}"))?
        .to_string();

    let network_name = network
        .and_then(|n| n.get("network_name"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    Ok(UrnetPassphraseCreateResult {
        by_jwt,
        seedphrase,
        network_name,
    })
}

fn parse_login_result(val: &Value) -> Result<UrnetPassphraseLoginResult, String> {
    if let Some(err_msg) = val
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
    {
        return Err(err_msg.to_string());
    }

    let by_jwt = val
        .get("network")
        .and_then(|n| n.get("by_jwt"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("登录失败：服务端未返回 network.by_jwt: {val}"))?
        .to_string();

    Ok(UrnetPassphraseLoginResult { by_jwt })
}

pub async fn create_passphrase_account(
    api_url: Option<&str>,
    network_name: Option<&str>,
    referral_code: Option<&str>,
    terms: bool,
    proxy_url: Option<&str>,
) -> Result<UrnetPassphraseCreateResult, String> {
    validate_create_terms(terms)?;
    let base = normalize_api_url(api_url)?;
    let client = build_client(proxy_url)?;

    let mut payload = json!({
        "terms": true,
        "result_errors": true,
    });
    if let Some(name) = network_name.map(str::trim).filter(|s| !s.is_empty()) {
        payload["network_name"] = json!(name);
    }
    if let Some(code) = referral_code.map(str::trim).filter(|s| !s.is_empty()) {
        payload["referral_code"] = json!(code);
    }

    let url = format!("{base}/auth/network-create");
    let resp = client
        .post(&url)
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("无法连接 URNetwork API ({url}): {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("读取注册响应失败: {e}"))?;

    if !status.is_success() {
        return Err(extract_error_message(status, &text));
    }

    let val: Value = serde_json::from_str(&text)
        .map_err(|e| format!("解析注册响应 JSON 失败: {e}"))?;
    parse_create_result(&val)
}

pub async fn login_with_passphrase(
    api_url: Option<&str>,
    seedphrase: &str,
    proxy_url: Option<&str>,
) -> Result<UrnetPassphraseLoginResult, String> {
    let phrase = seedphrase.trim();
    if phrase.is_empty() {
        return Err("请输入 Passphrase (seedphrase)".to_string());
    }
    let base = normalize_api_url(api_url)?;
    let client = build_client(proxy_url)?;

    let url = format!("{base}/auth/login");
    let resp = client
        .post(&url)
        .json(&json!({
            "seedphrase": phrase,
            "result_errors": true,
        }))
        .send()
        .await
        .map_err(|e| format!("无法连接 URNetwork API ({url}): {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("读取登录响应失败: {e}"))?;

    if !status.is_success() {
        return Err(extract_error_message(status, &text));
    }

    let val: Value = serde_json::from_str(&text)
        .map_err(|e| format!("解析登录响应 JSON 失败: {e}"))?;
    parse_login_result(&val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_api_url_and_rejects_bad_scheme() {
        assert_eq!(normalize_api_url(None).unwrap(), DEFAULT_API_URL);
        assert_eq!(
            normalize_api_url(Some(" https://api.bringyour.com/ ")).unwrap(),
            DEFAULT_API_URL
        );
        assert!(normalize_api_url(Some("ftp://example.com")).is_err());
    }

    #[test]
    fn requires_terms_consent() {
        assert!(validate_create_terms(false).is_err());
        assert!(validate_create_terms(true).is_ok());
    }

    #[test]
    fn parses_passphrase_create_result_and_error() {
        let ok = json!({
            "network": {
                "network_id": "abc",
                "network_name": "brave-fox-42",
                "by_jwt": "jwt-123"
            },
            "seedphrase": "alpha beta gamma delta"
        });
        let r = parse_create_result(&ok).unwrap();
        assert_eq!(r.by_jwt, "jwt-123");
        assert_eq!(r.seedphrase, "alpha beta gamma delta");
        assert_eq!(r.network_name.as_deref(), Some("brave-fox-42"));

        let err = json!({ "error": { "message": "rate limit exceeded" } });
        assert_eq!(parse_create_result(&err).unwrap_err(), "rate limit exceeded");

        let missing_phrase = json!({ "network": { "by_jwt": "jwt-123" } });
        assert!(parse_create_result(&missing_phrase).is_err());
    }

    #[test]
    fn parses_passphrase_login_result_and_error() {
        let ok = json!({ "network": { "by_jwt": "login-jwt" } });
        assert_eq!(parse_login_result(&ok).unwrap().by_jwt, "login-jwt");

        let bad = json!({ "error": { "message": "invalid seedphrase" } });
        assert_eq!(parse_login_result(&bad).unwrap_err(), "invalid seedphrase");
    }
}
