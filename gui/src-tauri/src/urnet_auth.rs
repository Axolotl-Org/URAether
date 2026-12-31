use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const DEFAULT_API_URL: &str = "https://api.bringyour.com";

#[derive(Debug, Clone, Deserialize)]
pub struct UrnetRegisterArgs {
    pub api_url: Option<String>,
    pub user_name: String,
    pub user_auth: String,
    pub password: String,
    pub network_name: String,
    pub referral_code: Option<String>,
    pub terms: bool,
    pub proxy_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UrnetRegisterResponse {
    /// `"verified"` when `by_jwt` is immediately issued, or `"verification_required"`.
    pub status: String,
    pub by_jwt: Option<String>,
    pub network_name: Option<String>,
    pub user_auth: Option<String>,
    pub send_error: Option<String>,
    pub seedphrase: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UrnetVerifyResponse {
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
            if let Some(retry) = val
                .get("error")
                .and_then(|e| e.get("retry_after_seconds"))
                .and_then(Value::as_u64)
            {
                if retry > 0 {
                    return format!("{msg}（请等待 {retry} 秒后重试）");
                }
            }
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

fn validate_register_args(args: &UrnetRegisterArgs) -> Result<(), String> {
    if !args.terms {
        return Err("请先勾选同意 URNetwork 服务条款".to_string());
    }
    if args.user_auth.trim().is_empty() {
        return Err("请填写邮箱或手机号".to_string());
    }
    if args.password.is_empty() {
        return Err("请设置密码".to_string());
    }
    if args.network_name.trim().is_empty() {
        return Err("请填写网络名称 (network_name)".to_string());
    }
    Ok(())
}

fn parse_register_result(val: &Value) -> Result<UrnetRegisterResponse, String> {
    if let Some(err_msg) = val
        .get("error")
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
    {
        return Err(err_msg.to_string());
    }

    if let Some(verif) = val.get("verification_required") {
        let user_auth = verif
            .get("user_auth")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let send_error = verif
            .get("send_error")
            .and_then(|se| {
                let msg = se.get("message").and_then(Value::as_str)?;
                let retry = se
                    .get("retry_after_seconds")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if retry > 0 {
                    Some(format!("{msg}（请等待 {retry} 秒后重试）"))
                } else {
                    Some(msg.to_string())
                }
            });
        return Ok(UrnetRegisterResponse {
            status: "verification_required".to_string(),
            by_jwt: None,
            network_name: None,
            user_auth,
            send_error,
            seedphrase: None,
        });
    }

    let network = val.get("network");
    let by_jwt = network
        .and_then(|n| n.get("by_jwt"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if by_jwt.is_some() {
        return Ok(UrnetRegisterResponse {
            status: "verified".to_string(),
            by_jwt,
            network_name: network
                .and_then(|n| n.get("network_name"))
                .and_then(Value::as_str)
                .map(ToString::to_string),
            user_auth: val
                .get("user_auth")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            send_error: None,
            seedphrase: val
                .get("seedphrase")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
        });
    }

    Err(format!("服务端返回了未预期的响应: {val}"))
}

fn parse_verify_result(val: &Value) -> Result<UrnetVerifyResponse, String> {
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
        .ok_or_else(|| "验证成功但服务端未返回 by_jwt".to_string())?;
    Ok(UrnetVerifyResponse {
        by_jwt: by_jwt.to_string(),
    })
}

pub async fn register(args: UrnetRegisterArgs) -> Result<UrnetRegisterResponse, String> {
    validate_register_args(&args)?;
    let base = normalize_api_url(args.api_url.as_deref())?;
    let client = build_client(args.proxy_url.as_deref())?;

    let user_name = if args.user_name.trim().is_empty() {
        args.network_name.trim().to_string()
    } else {
        args.user_name.trim().to_string()
    };

    let mut payload = json!({
        "user_name": user_name,
        "user_auth": args.user_auth.trim(),
        "password": args.password,
        "network_name": args.network_name.trim(),
        "terms": true,
        "verify_use_numeric": true,
        "product_updates": false,
        "result_errors": true,
    });
    if let Some(ref_code) = args
        .referral_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload["referral_code"] = json!(ref_code);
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
    parse_register_result(&val)
}

pub async fn verify(
    api_url: Option<&str>,
    user_auth: &str,
    verify_code: &str,
    proxy_url: Option<&str>,
) -> Result<UrnetVerifyResponse, String> {
    if user_auth.trim().is_empty() || verify_code.trim().is_empty() {
        return Err("请填写账号和验证码".to_string());
    }
    let base = normalize_api_url(api_url)?;
    let client = build_client(proxy_url)?;
    let url = format!("{base}/auth/verify");

    let resp = client
        .post(&url)
        .json(&json!({
            "user_auth": user_auth.trim(),
            "verify_code": verify_code.trim(),
        }))
        .send()
        .await
        .map_err(|e| format!("无法连接 URNetwork API ({url}): {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("读取验证响应失败: {e}"))?;

    if !status.is_success() {
        return Err(extract_error_message(status, &text));
    }

    let val: Value = serde_json::from_str(&text)
        .map_err(|e| format!("解析验证响应 JSON 失败: {e}"))?;
    parse_verify_result(&val)
}

pub async fn verify_send(
    api_url: Option<&str>,
    user_auth: &str,
    proxy_url: Option<&str>,
) -> Result<String, String> {
    if user_auth.trim().is_empty() {
        return Err("请填写邮箱或手机号".to_string());
    }
    let base = normalize_api_url(api_url)?;
    let client = build_client(proxy_url)?;
    let url = format!("{base}/auth/verify-send");

    let resp = client
        .post(&url)
        .json(&json!({
            "user_auth": user_auth.trim(),
            "result_errors": true,
        }))
        .send()
        .await
        .map_err(|e| format!("无法连接 URNetwork API ({url}): {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("读取响应失败: {e}"))?;

    if !status.is_success() {
        return Err(extract_error_message(status, &text));
    }

    if let Ok(val) = serde_json::from_str::<Value>(&text) {
        if val.get("error").is_some() {
            return Err(extract_error_message(status, &text));
        }
    }

    Ok("验证码已重新发送，请查收邮箱或短信".to_string())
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
    fn validates_required_register_fields() {
        let mut args = UrnetRegisterArgs {
            api_url: None,
            user_name: "".into(),
            user_auth: "user@example.com".into(),
            password: "secret".into(),
            network_name: "my-net".into(),
            referral_code: None,
            terms: false,
            proxy_url: None,
        };
        assert!(validate_register_args(&args).is_err());
        args.terms = true;
        assert!(validate_register_args(&args).is_ok());
        args.network_name = "  ".into();
        assert!(validate_register_args(&args).is_err());
    }

    #[test]
    fn parses_all_register_response_variants() {
        let verified = json!({
            "network": {
                "network_id": "123",
                "network_name": "my-net",
                "by_jwt": "jwt-token"
            },
            "user_auth": "user@example.com",
            "seedphrase": "one two three"
        });
        let r = parse_register_result(&verified).unwrap();
        assert_eq!(r.status, "verified");
        assert_eq!(r.by_jwt.as_deref(), Some("jwt-token"));
        assert_eq!(r.seedphrase.as_deref(), Some("one two three"));

        let pending = json!({
            "verification_required": {
                "user_auth": "user@example.com"
            }
        });
        let r2 = parse_register_result(&pending).unwrap();
        assert_eq!(r2.status, "verification_required");
        assert_eq!(r2.user_auth.as_deref(), Some("user@example.com"));
        assert!(r2.send_error.is_none());

        let pending_err = json!({
            "verification_required": {
                "user_auth": "user@example.com",
                "send_error": {
                    "code": "rate_limited",
                    "message": "too many requests",
                    "retry_after_seconds": 60
                }
            }
        });
        let r3 = parse_register_result(&pending_err).unwrap();
        assert_eq!(r3.status, "verification_required");
        assert!(r3.send_error.unwrap().contains("60"));

        let err = json!({
            "error": {
                "message": "network name already taken"
            }
        });
        assert_eq!(
            parse_register_result(&err).unwrap_err(),
            "network name already taken"
        );
    }

    #[test]
    fn parses_verify_response_and_error() {
        let ok = json!({ "network": { "by_jwt": "verified-jwt" } });
        assert_eq!(parse_verify_result(&ok).unwrap().by_jwt, "verified-jwt");
        let bad = json!({ "error": { "message": "invalid code" } });
        assert_eq!(parse_verify_result(&bad).unwrap_err(), "invalid code");
    }
}
