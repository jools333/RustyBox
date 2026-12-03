use crate::profiles::{parse_profile_uri, Profile};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use chrono::Utc;
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

#[derive(Error, Debug)]
pub enum SubscriptionError {
    #[error("Invalid subscription URL: {0}")]
    InvalidUrl(String),
    #[error("Failed to fetch subscription: {0}")]
    FetchFailed(String),
    #[error("HTTP error {0}: {1}")]
    HttpStatus(u16, String),
    #[error("No valid VPN profiles found in subscription")]
    NoValidProfiles,
    #[error("Subscription not found: {0}")]
    NotFound(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SubscriptionUserInfo {
    pub upload: u64,
    pub download: u64,
    pub total: Option<u64>,
    pub expire: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub update_interval_hours: Option<u64>,
    #[serde(default)]
    pub last_updated: Option<String>,
    #[serde(default)]
    pub userinfo: Option<SubscriptionUserInfo>,
    #[serde(default)]
    pub web_page_url: Option<String>,
    #[serde(default)]
    pub support_url: Option<String>,
    #[serde(default)]
    pub announce: Option<String>,
    #[serde(default)]
    pub announce_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionImportResult {
    pub subscription: Subscription,
    pub imported_count: usize,
    pub skipped_count: usize,
}

#[derive(Clone, Default)]
pub struct SubscriptionManager {
    subscriptions: Arc<RwLock<Vec<Subscription>>>,
}

impl SubscriptionManager {
    pub fn new(initial: Vec<Subscription>) -> Self {
        Self {
            subscriptions: Arc::new(RwLock::new(initial)),
        }
    }

    pub fn list(&self) -> Vec<Subscription> {
        self.subscriptions
            .read()
            .map(|l| l.clone())
            .unwrap_or_default()
    }

    pub fn get(&self, id: &str) -> Option<Subscription> {
        self.subscriptions
            .read()
            .ok()?
            .iter()
            .find(|s| s.id == id)
            .cloned()
    }

    pub fn find_by_url(&self, url: &str) -> Option<Subscription> {
        let normalized = url.trim();
        self.subscriptions
            .read()
            .ok()?
            .iter()
            .find(|s| s.url.trim() == normalized)
            .cloned()
    }

    pub fn add(&self, sub: Subscription) {
        if let Ok(mut list) = self.subscriptions.write() {
            list.push(sub);
        }
    }

    pub fn update(&self, sub: Subscription) -> Result<(), SubscriptionError> {
        let mut list = self
            .subscriptions
            .write()
            .map_err(|_| SubscriptionError::NotFound("Lock error".to_string()))?;
        if let Some(existing) = list.iter_mut().find(|s| s.id == sub.id) {
            *existing = sub;
            Ok(())
        } else {
            Err(SubscriptionError::NotFound(sub.id))
        }
    }

    pub fn delete(&self, id: &str) -> Result<Subscription, SubscriptionError> {
        let mut list = self
            .subscriptions
            .write()
            .map_err(|_| SubscriptionError::NotFound("Lock error".to_string()))?;
        if let Some(pos) = list.iter().position(|s| s.id == id) {
            Ok(list.remove(pos))
        } else {
            Err(SubscriptionError::NotFound(id.to_string()))
        }
    }

    pub fn set_subscriptions(&self, subs: Vec<Subscription>) {
        if let Ok(mut list) = self.subscriptions.write() {
            *list = subs;
        }
    }
}

pub fn validate_subscription_url(raw_url: &str) -> Result<Url, SubscriptionError> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed).map_err(|e| SubscriptionError::InvalidUrl(e.to_string()))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(SubscriptionError::InvalidUrl(format!(
                "Unsupported URL scheme '{}': expected http or https",
                other
            )));
        }
    }
    if parsed.host_str().unwrap_or("").is_empty() {
        return Err(SubscriptionError::InvalidUrl("Missing host".to_string()));
    }
    Ok(parsed)
}

fn decode_base64_str(input: &str) -> Option<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    let bytes = STANDARD
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(cleaned.trim_end_matches('=')))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(cleaned.trim_end_matches('=')))
        .ok()?;
    String::from_utf8(bytes).ok()
}

pub fn decode_header_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(b64) = trimmed.strip_prefix("base64:") {
        if let Some(decoded) = decode_base64_str(b64) {
            return decoded.trim().to_string();
        }
    }
    trimmed.to_string()
}

pub fn parse_subscription_userinfo(raw: &str) -> Option<SubscriptionUserInfo> {
    let mut upload: Option<u64> = None;
    let mut download: Option<u64> = None;
    let mut total: Option<u64> = None;
    let mut expire: Option<i64> = None;

    for part in raw.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "upload" => upload = val.parse::<u64>().ok(),
                "download" => download = val.parse::<u64>().ok(),
                "total" => {
                    if let Ok(t) = val.parse::<u64>() {
                        total = if t > 0 { Some(t) } else { None };
                    }
                }
                "expire" => {
                    if let Ok(e) = val.parse::<i64>() {
                        expire = if e > 0 { Some(e) } else { None };
                    }
                }
                _ => {}
            }
        }
    }

    if upload.is_some() || download.is_some() || total.is_some() || expire.is_some() {
        Some(SubscriptionUserInfo {
            upload: upload.unwrap_or(0),
            download: download.unwrap_or(0),
            total,
            expire,
        })
    } else {
        None
    }
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn decode_subscription_body(body: &str) -> String {
    let trimmed = body.trim();
    // If the body already looks like plain-text URIs (contains "://" on the first non-empty line),
    // return it directly.
    if let Some(first_line) = trimmed.lines().map(str::trim).find(|l| !l.is_empty()) {
        if first_line.contains("://") {
            return trimmed.to_string();
        }
    }
    if let Some(decoded) = decode_base64_str(trimmed) {
        return decoded;
    }
    trimmed.to_string()
}

pub fn parse_subscription_profiles(body: &str, subscription_id: &str) -> (Vec<Profile>, usize) {
    let decoded = decode_subscription_body(body);
    let mut profiles = Vec::new();
    let mut skipped = 0usize;

    for raw_line in decoded.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_profile_uri(line) {
            Ok(mut profile) => {
                profile.subscription_id = Some(subscription_id.to_string());
                profiles.push(profile);
            }
            Err(_) => {
                skipped += 1;
            }
        }
    }

    (profiles, skipped)
}

pub struct FetchedSubscription {
    pub subscription: Subscription,
    pub profiles: Vec<Profile>,
    pub skipped_count: usize,
}

pub async fn fetch_subscription(
    raw_url: &str,
    existing_id: Option<&str>,
    fallback_name: Option<&str>,
) -> Result<FetchedSubscription, SubscriptionError> {
    let parsed_url = validate_subscription_url(raw_url)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(concat!(
            "RustyBox/",
            env!("CARGO_PKG_VERSION"),
            " (sing-box)"
        ))
        .build()
        .map_err(|e| SubscriptionError::FetchFailed(e.to_string()))?;

    let resp = client
        .get(parsed_url.clone())
        .send()
        .await
        .map_err(|e| SubscriptionError::FetchFailed(e.to_string()))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(SubscriptionError::HttpStatus(
            status.as_u16(),
            status
                .canonical_reason()
                .unwrap_or("Request failed")
                .to_string(),
        ));
    }

    let headers = resp.headers().clone();
    let body = resp
        .text()
        .await
        .map_err(|e| SubscriptionError::FetchFailed(e.to_string()))?;

    let sub_id = existing_id
        .map(|s| s.to_string())
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let (profiles, skipped_count) = parse_subscription_profiles(&body, &sub_id);
    if profiles.is_empty() {
        return Err(SubscriptionError::NoValidProfiles);
    }

    let title = header_str(&headers, "profile-title")
        .map(|v| decode_header_value(&v))
        .filter(|v| !v.is_empty())
        .or_else(|| {
            fallback_name
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| parsed_url.host_str().unwrap_or("Subscription").to_string());

    let update_interval_hours =
        header_str(&headers, "profile-update-interval").and_then(|v| v.parse::<u64>().ok());

    let userinfo =
        header_str(&headers, "subscription-userinfo").and_then(|v| parse_subscription_userinfo(&v));

    let web_page_url = header_str(&headers, "profile-web-page-url");
    let support_url = header_str(&headers, "support-url");
    let announce = header_str(&headers, "announce")
        .map(|v| decode_header_value(&v))
        .filter(|v| !v.is_empty());
    let announce_url = header_str(&headers, "announce-url");

    let subscription = Subscription {
        id: sub_id,
        name: title,
        url: parsed_url.to_string(),
        update_interval_hours,
        last_updated: Some(Utc::now().to_rfc3339()),
        userinfo,
        web_page_url,
        support_url,
        announce,
        announce_url,
    };

    Ok(FetchedSubscription {
        subscription,
        profiles,
        skipped_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_header_value_base64() {
        assert_eq!(
            decode_header_value("base64:VkxFU1MgU1BBQ0U="),
            "VLESS SPACE"
        );
        assert_eq!(decode_header_value("Plain Title"), "Plain Title");
    }

    #[test]
    fn test_parse_subscription_userinfo() {
        let info = parse_subscription_userinfo(
            "upload=0; download=112490607; total=10737418240; expire=1796727025",
        )
        .expect("Should parse userinfo");
        assert_eq!(info.upload, 0);
        assert_eq!(info.download, 112490607);
        assert_eq!(info.total, Some(10737418240));
        assert_eq!(info.expire, Some(1796727025));
    }

    #[test]
    fn test_parse_subscription_userinfo_unlimited_and_no_expire() {
        let info = parse_subscription_userinfo("upload=1024; download=2048; total=0; expire=0")
            .expect("Should parse userinfo");
        assert_eq!(info.upload, 1024);
        assert_eq!(info.download, 2048);
        assert_eq!(info.total, None);
        assert_eq!(info.expire, None);
    }

    #[test]
    fn test_parse_base64_subscription_body() {
        let raw_uris = "vless://b831381d-6324-4d53-ad4f-8cda98b3f811@example.com:443?security=reality&sni=test.com&fp=chrome&pbk=enlGdIoYJfgX5TRxi5iQnDDFG-6TVwrPLtj00OdXvlM&sid=1234&flow=xtls-rprx-vision&type=tcp#Node1\n\
                        ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@ss.example.com:8388#Node2\n";
        let encoded = STANDARD.encode(raw_uris.as_bytes());
        let (profiles, skipped) = parse_subscription_profiles(&encoded, "sub-123");
        assert_eq!(skipped, 0);
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].name, "Node1");
        assert_eq!(profiles[0].subscription_id.as_deref(), Some("sub-123"));
        assert_eq!(profiles[1].name, "Node2");
        assert_eq!(profiles[1].subscription_id.as_deref(), Some("sub-123"));
    }

    #[test]
    fn test_parse_plain_subscription_body_skips_unsupported() {
        let raw_uris = "vless://b831381d-6324-4d53-ad4f-8cda98b3f811@example.com:443?security=reality&sni=test.com&fp=chrome&pbk=enlGdIoYJfgX5TRxi5iQnDDFG-6TVwrPLtj00OdXvlM&sid=1234&flow=xtls-rprx-vision&type=tcp#Node1\n\
                        trojan://secret@example.com:443#UnsupportedTrojan\n";
        let (profiles, skipped) = parse_subscription_profiles(raw_uris, "sub-456");
        assert_eq!(profiles.len(), 1);
        assert_eq!(skipped, 1);
        assert_eq!(profiles[0].subscription_id.as_deref(), Some("sub-456"));
    }

    #[test]
    fn test_validate_subscription_url() {
        assert!(validate_subscription_url("https://go.profilegrid.net/sub/abc").is_ok());
        assert!(validate_subscription_url("http://example.com/sub").is_ok());
        assert!(validate_subscription_url("vless://abc@example.com:443").is_err());
        assert!(validate_subscription_url("not a url").is_err());
    }
}
