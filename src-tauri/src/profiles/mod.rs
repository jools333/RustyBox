use base64::{
    engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine as _,
};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

#[derive(Error, Debug, Clone, PartialEq)]
pub enum ProfileError {
    #[error("Invalid URI format: {0}")]
    InvalidUri(String),
    #[error("Unsupported protocol scheme: {0}")]
    UnsupportedScheme(String),
    #[error("Invalid UUID: {0}")]
    InvalidUuid(String),
    #[error("Invalid host or port: {0}")]
    InvalidHostOrPort(String),
    #[error("Invalid Shadowsocks payload: {0}")]
    InvalidShadowsocksPayload(String),
    #[error("Missing required parameter: {0}")]
    MissingParameter(String),
    #[error("Profile not found: {0}")]
    NotFound(String),
    #[error("Invalid OpenVPN configuration: {0}")]
    InvalidOvpn(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OpenvpnConfig {
    pub proto: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub ca_cert: Option<String>,
    pub client_cert: Option<String>,
    pub client_key: Option<String>,
    pub cipher: Option<String>,
    pub comp_lzo: bool,
    pub tls_auth: Option<String>,
    pub tls_crypt: Option<String>,
    pub auth_user_pass_required: bool,
    pub raw_ovpn: Option<String>,
    #[serde(default)]
    pub auth: Option<String>,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_password: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_client_key: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct VlessConfig {
    pub uuid: String,
    pub flow: Option<String>,
    pub network: Option<String>,
    pub tls: bool,
    pub sni: Option<String>,
    pub fingerprint: Option<String>,
    pub reality: bool,
    pub public_key: Option<String>,
    pub short_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_fragment: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalmask: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spider_x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
}

impl VlessConfig {
    /// Returns true when this profile relies on Xray-core features that
    /// official sing-box 1.14 does not natively support (VLESS Encryption,
    /// non-fragment finalmask such as `header-custom`, or `xhttp` transport).
    pub fn requires_xray(&self) -> bool {
        let has_vless_encryption = self
            .encryption
            .as_deref()
            .map(str::trim)
            .map(|e| !e.is_empty() && !e.eq_ignore_ascii_case("none"))
            .unwrap_or(false);
        if has_vless_encryption {
            return true;
        }

        if let Some(ref fm) = self.finalmask {
            if finalmask_requires_xray(fm) {
                return true;
            }
        }

        if let Some(ref net) = self.network {
            let lowered = net.trim().to_ascii_lowercase();
            if lowered == "xhttp" || lowered == "splithttp" {
                return true;
            }
        }

        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ShadowsocksConfig {
    pub method: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_password: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SshConfig {
    pub user: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub private_key_path: Option<String>,
    #[serde(default)]
    pub private_key_passphrase: Option<String>,
    #[serde(default)]
    pub host_key: Option<Vec<String>>,
    #[serde(default)]
    pub client_version: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_password: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_private_key: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_passphrase: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type")]
pub enum ProtocolConfig {
    Vless(VlessConfig),
    Shadowsocks(ShadowsocksConfig),
    Openvpn(OpenvpnConfig),
    Ssh(SshConfig),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub server: String,
    pub port: u16,
    pub protocol: ProtocolConfig,
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub only_network_resources: bool,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub subscription_id: Option<String>,
}

impl Profile {
    pub fn new_vless(name: String, server: String, port: u16, config: VlessConfig) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name,
            server,
            port,
            protocol: ProtocolConfig::Vless(config),
            latency_ms: None,
            only_network_resources: false,
            mtu: None,
            subscription_id: None,
        }
    }

    pub fn new_shadowsocks(
        name: String,
        server: String,
        port: u16,
        config: ShadowsocksConfig,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name,
            server,
            port,
            protocol: ProtocolConfig::Shadowsocks(config),
            latency_ms: None,
            only_network_resources: false,
            mtu: None,
            subscription_id: None,
        }
    }

    pub fn new_openvpn(name: String, server: String, port: u16, config: OpenvpnConfig) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name,
            server,
            port,
            protocol: ProtocolConfig::Openvpn(config),
            latency_ms: None,
            only_network_resources: false,
            mtu: None,
            subscription_id: None,
        }
    }

    pub fn new_ssh(name: String, server: String, port: u16, config: SshConfig) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name,
            server,
            port,
            protocol: ProtocolConfig::Ssh(config),
            latency_ms: None,
            only_network_resources: false,
            mtu: None,
            subscription_id: None,
        }
    }

    pub fn requires_xray(&self) -> bool {
        matches!(&self.protocol, ProtocolConfig::Vless(cfg) if cfg.requires_xray())
    }

    /// Returns a copy of the profile with secret fields stripped for safe IPC/UI display.
    /// Boolean `has_*` flags indicate whether each secret is currently stored.
    pub fn redacted_for_ui(&self) -> Self {
        let mut copy = self.clone();
        match &mut copy.protocol {
            ProtocolConfig::Ssh(cfg) => {
                cfg.has_password = cfg
                    .password
                    .as_deref()
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                cfg.has_private_key = cfg
                    .private_key
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                cfg.has_passphrase = cfg
                    .private_key_passphrase
                    .as_deref()
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                cfg.password = None;
                cfg.private_key = None;
                cfg.private_key_passphrase = None;
            }
            ProtocolConfig::Shadowsocks(cfg) => {
                cfg.has_password = !cfg.password.is_empty();
                cfg.password.clear();
            }
            ProtocolConfig::Openvpn(cfg) => {
                cfg.has_password = cfg
                    .password
                    .as_deref()
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                cfg.has_client_key = cfg
                    .client_key
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                cfg.password = None;
                cfg.client_key = None;
            }
            ProtocolConfig::Vless(_) => {}
        }
        copy
    }

    /// Restores any unchanged secrets from `existing` when a profile comes back from the UI
    /// with `has_* = true` and empty/None secret fields. Clears `has_*` flags afterwards.
    pub fn merge_redacted_secrets(&mut self, existing: &Profile) {
        match (&mut self.protocol, &existing.protocol) {
            (ProtocolConfig::Ssh(new_cfg), ProtocolConfig::Ssh(old_cfg)) => {
                if new_cfg
                    .password
                    .as_deref()
                    .map(|s| s.is_empty())
                    .unwrap_or(true)
                    && new_cfg.has_password
                {
                    new_cfg.password = old_cfg.password.clone();
                }
                if new_cfg
                    .private_key
                    .as_deref()
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
                    && new_cfg.has_private_key
                {
                    new_cfg.private_key = old_cfg.private_key.clone();
                }
                if new_cfg
                    .private_key_passphrase
                    .as_deref()
                    .map(|s| s.is_empty())
                    .unwrap_or(true)
                    && new_cfg.has_passphrase
                {
                    new_cfg.private_key_passphrase = old_cfg.private_key_passphrase.clone();
                }
                new_cfg.has_password = false;
                new_cfg.has_private_key = false;
                new_cfg.has_passphrase = false;
            }
            (ProtocolConfig::Shadowsocks(new_cfg), ProtocolConfig::Shadowsocks(old_cfg)) => {
                if new_cfg.password.is_empty() && new_cfg.has_password {
                    new_cfg.password = old_cfg.password.clone();
                }
                new_cfg.has_password = false;
            }
            (ProtocolConfig::Openvpn(new_cfg), ProtocolConfig::Openvpn(old_cfg)) => {
                if new_cfg
                    .password
                    .as_deref()
                    .map(|s| s.is_empty())
                    .unwrap_or(true)
                    && new_cfg.has_password
                {
                    new_cfg.password = old_cfg.password.clone();
                }
                if new_cfg
                    .client_key
                    .as_deref()
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
                    && new_cfg.has_client_key
                {
                    new_cfg.client_key = old_cfg.client_key.clone();
                }
                new_cfg.has_password = false;
                new_cfg.has_client_key = false;
            }
            _ => {}
        }
    }

    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.server.trim().is_empty() {
            return Err(ProfileError::InvalidHostOrPort(
                "Server host cannot be empty".to_string(),
            ));
        }
        if self.port == 0 {
            return Err(ProfileError::InvalidHostOrPort(
                "Port must be between 1 and 65535".to_string(),
            ));
        }

        match &self.protocol {
            ProtocolConfig::Vless(cfg) => {
                let uuid_trimmed = cfg.uuid.trim();
                if uuid_trimmed.is_empty() {
                    return Err(ProfileError::MissingParameter(
                        "UUID cannot be empty".to_string(),
                    ));
                }
                Uuid::parse_str(uuid_trimmed)
                    .map_err(|_| ProfileError::InvalidUuid(cfg.uuid.clone()))?;
                if cfg.reality && cfg.public_key.as_deref().unwrap_or("").trim().is_empty() {
                    return Err(ProfileError::MissingParameter(
                        "REALITY requires 'pbk' (public key)".to_string(),
                    ));
                }
            }
            ProtocolConfig::Shadowsocks(cfg) => {
                if cfg.method.trim().is_empty() {
                    return Err(ProfileError::MissingParameter(
                        "Cipher method cannot be empty".to_string(),
                    ));
                }
                if cfg.password.trim().is_empty() {
                    return Err(ProfileError::MissingParameter(
                        "Password cannot be empty".to_string(),
                    ));
                }
            }
            ProtocolConfig::Openvpn(cfg) => {
                if cfg.proto.trim().is_empty() {
                    return Err(ProfileError::MissingParameter(
                        "Protocol cannot be empty".to_string(),
                    ));
                }
            }
            ProtocolConfig::Ssh(cfg) => {
                if cfg.user.trim().is_empty() {
                    return Err(ProfileError::MissingParameter(
                        "SSH username cannot be empty".to_string(),
                    ));
                }
                let has_password = cfg
                    .password
                    .as_deref()
                    .map(|p| !p.is_empty())
                    .unwrap_or(false);
                let has_key = cfg
                    .private_key
                    .as_deref()
                    .map(|k| !k.trim().is_empty())
                    .unwrap_or(false);
                let has_key_path = cfg
                    .private_key_path
                    .as_deref()
                    .map(|p| !p.trim().is_empty())
                    .unwrap_or(false);
                if !has_password && !has_key && !has_key_path {
                    return Err(ProfileError::MissingParameter(
                        "SSH requires a password, private key, or private key path".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

pub fn parse_profile_uri(raw_uri: &str) -> Result<Profile, ProfileError> {
    let trimmed = raw_uri.trim();
    if trimmed.is_empty() {
        return Err(ProfileError::InvalidUri("Empty URI".to_string()));
    }

    if trimmed.starts_with("vless://") {
        parse_vless_uri(trimmed)
    } else if trimmed.starts_with("ss://") {
        parse_shadowsocks_uri(trimmed)
    } else if trimmed.starts_with("ssh://") {
        parse_ssh_uri(trimmed)
    } else {
        let scheme = trimmed.split("://").next().unwrap_or("unknown");
        Err(ProfileError::UnsupportedScheme(scheme.to_string()))
    }
}

fn parse_vless_uri(raw_uri: &str) -> Result<Profile, ProfileError> {
    let url = Url::parse(raw_uri).map_err(|e| ProfileError::InvalidUri(e.to_string()))?;

    let uuid_str = url.username();
    if uuid_str.is_empty() {
        return Err(ProfileError::MissingParameter("UUID is empty".to_string()));
    }
    Uuid::parse_str(uuid_str).map_err(|_| ProfileError::InvalidUuid(uuid_str.to_string()))?;

    let host = url
        .host_str()
        .ok_or_else(|| ProfileError::InvalidHostOrPort("Missing host".to_string()))?
        .to_string();

    let port = url
        .port()
        .ok_or_else(|| ProfileError::InvalidHostOrPort("Missing port".to_string()))?;

    let name = match url.fragment() {
        Some(frag) => percent_decode_str(frag)
            .decode_utf8()
            .unwrap_or_default()
            .to_string(),
        None => format!("VLESS {}:{}", host, port),
    };

    let mut security = String::new();
    let mut sni = None;
    let mut fp = None;
    let mut pbk = None;
    let mut sid = None;
    let mut flow = None;
    let mut network = None;
    let mut mtu = None;
    let mut tls_fragment = false;
    let mut encryption = None;
    let mut finalmask = None;
    let mut spider_x = None;
    let mut header_type = None;
    let mut path = None;
    let mut host_header = None;
    let mut service_name = None;

    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "security" => security = v.to_string(),
            "sni" | "peer" => sni = Some(v.to_string()),
            "fp" => fp = Some(v.to_string()),
            "pbk" => pbk = Some(v.to_string()),
            "sid" => sid = Some(v.to_string()),
            "spx" if !v.trim().is_empty() => spider_x = Some(v.to_string()),
            "flow" if !v.is_empty() => {
                flow = Some(v.to_string());
            }
            "type" => network = Some(v.to_string()),
            "headerType" if !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case("none") => {
                header_type = Some(v.to_string());
            }
            "path" if !v.trim().is_empty() => path = Some(v.to_string()),
            "host" if !v.trim().is_empty() => host_header = Some(v.to_string()),
            "serviceName" if !v.trim().is_empty() => service_name = Some(v.to_string()),
            "mtu" => mtu = v.parse::<u32>().ok(),
            "encryption" => {
                let trimmed = v.trim();
                if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("none") {
                    encryption = Some(trimmed.to_string());
                }
            }
            "fm" => {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    finalmask = Some(trimmed.to_string());
                    if has_fragment_finalmask(trimmed) {
                        tls_fragment = true;
                    }
                }
            }
            "fragment" => {
                let lowered = v.trim().to_ascii_lowercase();
                if !lowered.is_empty()
                    && lowered != "false"
                    && lowered != "0"
                    && lowered != "none"
                    && lowered != "off"
                {
                    tls_fragment = true;
                }
            }
            _ => {}
        }
    }

    let is_reality = security.eq_ignore_ascii_case("reality");
    let is_tls = is_reality || security.eq_ignore_ascii_case("tls");

    if is_reality && pbk.is_none() {
        return Err(ProfileError::MissingParameter(
            "REALITY requires 'pbk' (public key)".to_string(),
        ));
    }

    let vless_config = VlessConfig {
        uuid: uuid_str.to_string(),
        flow,
        network,
        tls: is_tls,
        sni,
        fingerprint: fp.or_else(|| {
            if is_reality {
                Some("chrome".to_string())
            } else {
                None
            }
        }),
        reality: is_reality,
        public_key: pbk,
        short_id: sid,
        tls_fragment,
        encryption,
        finalmask,
        spider_x,
        header_type,
        path,
        host: host_header,
        service_name,
    };

    Ok(Profile {
        id: Uuid::new_v4().to_string(),
        name,
        server: host,
        port,
        protocol: ProtocolConfig::Vless(vless_config),
        latency_ms: None,
        only_network_resources: false,
        mtu,
        subscription_id: None,
    })
}

fn has_fragment_finalmask(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(arr) = json.get("tcp").and_then(|v| v.as_array()) {
            return arr.iter().any(|entry| {
                entry
                    .get("type")
                    .and_then(|t| t.as_str())
                    .map(|t| t.eq_ignore_ascii_case("fragment"))
                    .unwrap_or(false)
            });
        }
        return false;
    }
    trimmed.to_ascii_lowercase().contains("fragment")
}

/// Returns true if a `fm` (finalmask) JSON payload contains masks that
/// sing-box 1.14 cannot emulate via `tls.fragment` (e.g. `header-custom`,
/// `noise`, `mkcp`, `salamander`, or any `udp` mask).
pub fn finalmask_requires_xray(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
    else {
        return false;
    };

    if let Some(udp_arr) = map.get("udp").and_then(|v| v.as_array()) {
        if !udp_arr.is_empty() {
            return true;
        }
    }

    if let Some(tcp_arr) = map.get("tcp").and_then(|v| v.as_array()) {
        if tcp_arr.iter().any(|entry| {
            entry
                .get("type")
                .and_then(|t| t.as_str())
                .map(|t| !t.eq_ignore_ascii_case("fragment"))
                .unwrap_or(true)
        }) {
            return true;
        }
    }

    map.iter().any(|(k, v)| {
        k != "tcp"
            && k != "udp"
            && !v.is_null()
            && v.as_array().map(|a| !a.is_empty()).unwrap_or(true)
    })
}

fn decode_base64_flexible(input: &str) -> Result<Vec<u8>, ProfileError> {
    if let Ok(bytes) = STANDARD.decode(input) {
        return Ok(bytes);
    }
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(input.trim_end_matches('=')) {
        return Ok(bytes);
    }
    let padded = match input.len() % 4 {
        2 => format!("{}==", input),
        3 => format!("{}=", input),
        _ => input.to_string(),
    };
    STANDARD
        .decode(&padded)
        .or_else(|_| URL_SAFE_NO_PAD.decode(padded.trim_end_matches('=')))
        .map_err(|e| ProfileError::InvalidShadowsocksPayload(e.to_string()))
}

fn parse_shadowsocks_userinfo(user_info_raw: &str) -> Result<(String, String), ProfileError> {
    // 1. If user_info_raw contains a colon, it is in plaintext `method:password` format (SIP002 modern/unencoded)
    // where method or password may contain percent-encoded characters.
    if let Some((method_raw, password_raw)) = user_info_raw.split_once(':') {
        let method = percent_decode_str(method_raw)
            .decode_utf8()
            .map_err(|e| ProfileError::InvalidShadowsocksPayload(e.to_string()))?
            .to_string();
        let password = percent_decode_str(password_raw)
            .decode_utf8()
            .map_err(|e| ProfileError::InvalidShadowsocksPayload(e.to_string()))?
            .to_string();
        return Ok((method, password));
    }

    // 2. Try Base64 decoding (standard SIP002 base64(method:password))
    if let Ok(decoded_bytes) = decode_base64_flexible(user_info_raw) {
        if let Ok(decoded_str) = String::from_utf8(decoded_bytes) {
            if let Some((method_raw, password_raw)) = decoded_str.split_once(':') {
                let method = percent_decode_str(method_raw)
                    .decode_utf8()
                    .map_err(|e| ProfileError::InvalidShadowsocksPayload(e.to_string()))?
                    .to_string();
                let password = percent_decode_str(password_raw)
                    .decode_utf8()
                    .map_err(|e| ProfileError::InvalidShadowsocksPayload(e.to_string()))?
                    .to_string();
                return Ok((method, password));
            }
        }
    }

    // 3. Try percent-decoding user_info_raw in case the separating colon was encoded as %3A
    let pct_decoded = percent_decode_str(user_info_raw)
        .decode_utf8()
        .map_err(|e| ProfileError::InvalidShadowsocksPayload(e.to_string()))?;
    if let Some((method_raw, password_raw)) = pct_decoded.split_once(':') {
        return Ok((method_raw.to_string(), password_raw.to_string()));
    }

    Err(ProfileError::InvalidShadowsocksPayload(
        "Missing colon in method:password".to_string(),
    ))
}

fn parse_shadowsocks_uri(raw_uri: &str) -> Result<Profile, ProfileError> {
    let trimmed = raw_uri.trim();
    if !trimmed.starts_with("ss://") {
        return Err(ProfileError::UnsupportedScheme(
            "Not a ss:// URI".to_string(),
        ));
    }

    let without_prefix = &trimmed["ss://".len()..];
    let (body, fragment) = match without_prefix.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (without_prefix, None),
    };

    let name = match fragment {
        Some(frag) => {
            let decoded = percent_decode_str(frag)
                .decode_utf8()
                .unwrap_or_default()
                .to_string();
            if decoded.trim().is_empty() {
                "Shadowsocks Server".to_string()
            } else {
                decoded
            }
        }
        None => "Shadowsocks Server".to_string(),
    };

    if let Some((user_info_raw, host_port)) = body.split_once('@') {
        let (method, password) = parse_shadowsocks_userinfo(user_info_raw)?;

        let mtu = host_port.split_once('?').and_then(|(_, q)| {
            q.split('&').find_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                if k.eq_ignore_ascii_case("mtu") {
                    v.parse::<u32>().ok()
                } else {
                    None
                }
            })
        });

        let host_port_clean = host_port
            .split('?')
            .next()
            .unwrap_or(host_port)
            .trim_end_matches('/');
        let (server_raw, port_str) = host_port_clean.rsplit_once(':').ok_or_else(|| {
            ProfileError::InvalidHostOrPort("Missing port in server:port".to_string())
        })?;

        let server = server_raw.trim_start_matches('[').trim_end_matches(']');
        let port: u16 = port_str
            .parse()
            .map_err(|_| ProfileError::InvalidHostOrPort(format!("Invalid port: {}", port_str)))?;

        return Ok(Profile {
            id: Uuid::new_v4().to_string(),
            name,
            server: server.to_string(),
            port,
            protocol: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
                method,
                password,
                has_password: false,
            }),
            latency_ms: None,
            only_network_resources: false,
            mtu,
            subscription_id: None,
        });
    }

    let decoded_body = decode_base64_flexible(body)?;
    let body_str = String::from_utf8(decoded_body)
        .map_err(|e| ProfileError::InvalidShadowsocksPayload(e.to_string()))?;

    let (user_info, host_port) = body_str.split_once('@').ok_or_else(|| {
        ProfileError::InvalidShadowsocksPayload("Missing @ in decoded ss payload".to_string())
    })?;

    let (method, password) = parse_shadowsocks_userinfo(user_info)?;

    let mtu = host_port.split_once('?').and_then(|(_, q)| {
        q.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            if k.eq_ignore_ascii_case("mtu") {
                v.parse::<u32>().ok()
            } else {
                None
            }
        })
    });

    let host_port_clean = host_port
        .split('?')
        .next()
        .unwrap_or(host_port)
        .trim_end_matches('/');
    let (server_raw, port_str) = host_port_clean.rsplit_once(':').ok_or_else(|| {
        ProfileError::InvalidHostOrPort("Missing port in server:port".to_string())
    })?;

    let server = server_raw.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port_str
        .parse()
        .map_err(|_| ProfileError::InvalidHostOrPort(format!("Invalid port: {}", port_str)))?;

    Ok(Profile {
        id: Uuid::new_v4().to_string(),
        name,
        server: server.to_string(),
        port,
        protocol: ProtocolConfig::Shadowsocks(ShadowsocksConfig {
            method,
            password,
            has_password: false,
        }),
        latency_ms: None,
        only_network_resources: false,
        mtu,
        subscription_id: None,
    })
}

fn parse_ssh_uri(raw_uri: &str) -> Result<Profile, ProfileError> {
    let url = Url::parse(raw_uri).map_err(|e| ProfileError::InvalidUri(e.to_string()))?;

    let host = url
        .host_str()
        .ok_or_else(|| ProfileError::InvalidHostOrPort("Missing SSH server host".to_string()))?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    if host.is_empty() {
        return Err(ProfileError::InvalidHostOrPort(
            "Empty SSH server host".to_string(),
        ));
    }

    let port = url.port().unwrap_or(22);

    let raw_user = url.username();
    let user = if raw_user.is_empty() {
        "root".to_string()
    } else {
        percent_decode_str(raw_user)
            .decode_utf8()
            .map_err(|e| ProfileError::InvalidUri(e.to_string()))?
            .to_string()
    };

    let password = match url.password() {
        Some(pwd) if !pwd.is_empty() => Some(
            percent_decode_str(pwd)
                .decode_utf8()
                .map_err(|e| ProfileError::InvalidUri(e.to_string()))?
                .to_string(),
        ),
        _ => None,
    };

    let name = match url.fragment() {
        Some(frag) if !frag.trim().is_empty() => percent_decode_str(frag.trim())
            .decode_utf8()
            .map_err(|e| ProfileError::InvalidUri(e.to_string()))?
            .to_string(),
        _ => format!("{}@{}", user, host),
    };

    let mut private_key_path = None;
    let mut private_key_passphrase = None;
    let mut client_version = None;
    let mut mtu = None;

    for (k, v) in url.query_pairs() {
        let val = v.trim().to_string();
        if val.is_empty() {
            continue;
        }
        match k.as_ref() {
            "private_key_path" | "key" | "identity" => private_key_path = Some(val),
            "private_key_passphrase" | "passphrase" => private_key_passphrase = Some(val),
            "client_version" => client_version = Some(val),
            "mtu" => {
                if let Ok(m) = val.parse::<u32>() {
                    if m > 0 {
                        mtu = Some(m);
                    }
                }
            }
            _ => {}
        }
    }

    Ok(Profile {
        id: Uuid::new_v4().to_string(),
        name,
        server: host,
        port,
        protocol: ProtocolConfig::Ssh(SshConfig {
            user,
            password,
            private_key: None,
            private_key_path,
            private_key_passphrase,
            host_key: None,
            client_version,
            has_password: false,
            has_private_key: false,
            has_passphrase: false,
        }),
        latency_ms: None,
        only_network_resources: false,
        mtu,
        subscription_id: None,
    })
}

fn tokenize_ovpn_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quote: Option<char> = None;

    for ch in line.chars() {
        if let Some(quote_char) = in_quote {
            if ch == quote_char {
                in_quote = None;
            } else {
                current.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
        } else if ch == '#' || ch == ';' {
            break;
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(current);
                current = String::new();
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Parses an OpenVPN configuration text into a RustyBox Profile.
///
/// If `base_dir` is provided and relative file paths are specified in `ca`, `cert`, `key`,
/// etc., they will be read from `base_dir` and inlined into the resulting profile.
#[allow(clippy::collapsible_match)]
fn load_ovpn_file_ref(
    file_arg: &str,
    base_dir: Option<&std::path::Path>,
    file_desc: &str,
) -> Result<String, ProfileError> {
    if let Some(base) = base_dir {
        let path = if std::path::Path::new(file_arg).is_relative() {
            base.join(file_arg)
        } else {
            std::path::PathBuf::from(file_arg)
        };
        match std::fs::read_to_string(&path) {
            Ok(data) => return Ok(data),
            Err(e) => {
                return Err(ProfileError::InvalidOvpn(format!(
                    "{} file '{}' could not be read: {}",
                    file_desc,
                    path.display(),
                    e
                )));
            }
        }
    }

    let p = std::path::Path::new(file_arg);
    if p.is_file() {
        match std::fs::read_to_string(p) {
            Ok(data) => return Ok(data),
            Err(e) => {
                return Err(ProfileError::InvalidOvpn(format!(
                    "{} file '{}' could not be read: {}",
                    file_desc,
                    p.display(),
                    e
                )));
            }
        }
    }

    Err(ProfileError::InvalidOvpn(format!(
        "External {} file '{}' referenced in .ovpn could not be found. Please import the .ovpn file using the native file picker.",
        file_desc,
        file_arg
    )))
}

pub fn parse_ovpn(
    content: &str,
    base_dir: Option<&std::path::Path>,
    default_name: Option<&str>,
) -> Result<Profile, ProfileError> {
    let mut server: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut proto = "udp".to_string();
    let mut cipher: Option<String> = None;
    let mut comp_lzo = false;
    let mut auth_user_pass_required = false;
    let mut username: Option<String> = None;
    let mut password: Option<String> = None;
    let mut ca_cert: Option<String> = None;
    let mut client_cert: Option<String> = None;
    let mut client_key: Option<String> = None;
    let mut tls_auth: Option<String> = None;
    let mut tls_crypt: Option<String> = None;
    let mut auth: Option<String> = None;
    let mut server_name: Option<String> = None;
    let mut ovpn_mtu: Option<u32> = None;

    // First pass: extract inline blocks like <ca>...</ca>, <cert>...</cert>, <key>...</key>
    let mut inline_blocks: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut current_block_tag: Option<String> = None;
    let mut current_block_content = String::new();
    let mut non_block_lines = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(ref tag) = current_block_tag {
            let close_tag = format!("</{}>", tag);
            if trimmed.eq_ignore_ascii_case(&close_tag) {
                inline_blocks.insert(tag.clone(), current_block_content.trim().to_string());
                current_block_tag = None;
                current_block_content.clear();
            } else {
                current_block_content.push_str(line);
                current_block_content.push('\n');
            }
            continue;
        }

        if trimmed.starts_with('<') && trimmed.ends_with('>') && !trimmed.starts_with("</") {
            let tag = trimmed[1..trimmed.len() - 1].trim().to_lowercase();
            if matches!(
                tag.as_str(),
                "ca" | "cert" | "key" | "tls-auth" | "tls-crypt" | "auth-user-pass" | "secret"
            ) {
                current_block_tag = Some(tag);
                current_block_content.clear();
                continue;
            }
        }

        non_block_lines.push(line);
    }

    if let Some(ca) = inline_blocks.get("ca") {
        ca_cert = Some(ca.clone());
    }
    if let Some(cert) = inline_blocks.get("cert") {
        client_cert = Some(cert.clone());
    }
    if let Some(key) = inline_blocks.get("key") {
        client_key = Some(key.clone());
    }
    if let Some(ta) = inline_blocks.get("tls-auth") {
        tls_auth = Some(ta.clone());
    }
    if let Some(tc) = inline_blocks.get("tls-crypt") {
        tls_crypt = Some(tc.clone());
    }
    if let Some(creds) = inline_blocks.get("auth-user-pass") {
        auth_user_pass_required = true;
        let mut lines = creds.lines();
        if let Some(u) = lines.next() {
            username = Some(u.trim().to_string());
        }
        if let Some(p) = lines.next() {
            password = Some(p.trim().to_string());
        }
    }

    // Second pass: parse line-by-line directives
    for line in non_block_lines {
        let tokens = tokenize_ovpn_line(line);
        if tokens.is_empty() {
            continue;
        }

        let directive = tokens[0].to_lowercase();
        match directive.as_str() {
            "remote" => {
                if tokens.len() >= 2 {
                    if server.is_none() {
                        server = Some(tokens[1].clone());
                    }
                    if tokens.len() >= 3 && port.is_none() {
                        if let Ok(p) = tokens[2].parse::<u16>() {
                            port = Some(p);
                        }
                    }
                    if tokens.len() >= 4 {
                        let p = tokens[3].to_lowercase();
                        if p.contains("tcp") {
                            proto = "tcp".to_string();
                        } else if p.contains("udp") {
                            proto = "udp".to_string();
                        }
                    }
                }
            }
            "port" | "rport" => {
                if tokens.len() >= 2 && port.is_none() {
                    if let Ok(p) = tokens[1].parse::<u16>() {
                        port = Some(p);
                    }
                }
            }
            "proto" => {
                if tokens.len() >= 2 {
                    let p = tokens[1].to_lowercase();
                    if p.contains("tcp") {
                        proto = "tcp".to_string();
                    } else {
                        proto = "udp".to_string();
                    }
                }
            }
            "dev" => {
                if tokens.len() >= 2 {
                    let dev = tokens[1].to_lowercase();
                    if dev.starts_with("tap") {
                        return Err(ProfileError::InvalidOvpn(
                            "TAP mode is not supported by RustyBox (only TUN mode is supported)"
                                .to_string(),
                        ));
                    }
                }
            }
            "cipher" => {
                if tokens.len() >= 2 && cipher.is_none() {
                    cipher = Some(tokens[1].clone());
                }
            }
            "data-ciphers" => {
                if tokens.len() >= 2 && cipher.is_none() {
                    cipher = Some(tokens[1].clone());
                }
            }
            "comp-lzo" | "compress" => {
                comp_lzo = true;
            }
            "auth-user-pass" => {
                auth_user_pass_required = true;
                if tokens.len() >= 2 && username.is_none() {
                    let file_arg = &tokens[1];
                    if let Some(base) = base_dir {
                        let path = if std::path::Path::new(file_arg).is_relative() {
                            base.join(file_arg)
                        } else {
                            std::path::PathBuf::from(file_arg)
                        };
                        if let Ok(file_content) = std::fs::read_to_string(&path) {
                            let mut lines = file_content.lines();
                            if let Some(u) = lines.next() {
                                username = Some(u.trim().to_string());
                            }
                            if let Some(p) = lines.next() {
                                password = Some(p.trim().to_string());
                            }
                        }
                    }
                }
            }
            "ca" if ca_cert.is_none() && tokens.len() >= 2 => {
                ca_cert = Some(load_ovpn_file_ref(&tokens[1], base_dir, "CA certificate")?);
            }
            "cert" if client_cert.is_none() && tokens.len() >= 2 => {
                client_cert = Some(load_ovpn_file_ref(
                    &tokens[1],
                    base_dir,
                    "Client certificate",
                )?);
            }
            "key" if client_key.is_none() && tokens.len() >= 2 => {
                client_key = Some(load_ovpn_file_ref(
                    &tokens[1],
                    base_dir,
                    "Client private key",
                )?);
            }
            "tls-auth" if tls_auth.is_none() && tokens.len() >= 2 => {
                tls_auth = Some(load_ovpn_file_ref(&tokens[1], base_dir, "TLS Auth key")?);
            }
            "tls-crypt" if tls_crypt.is_none() && tokens.len() >= 2 => {
                tls_crypt = Some(load_ovpn_file_ref(&tokens[1], base_dir, "TLS Crypt key")?);
            }
            "auth" if auth.is_none() && tokens.len() >= 2 => {
                let a = tokens[1].to_uppercase();
                if a != "NONE" {
                    auth = Some(a);
                }
            }
            "verify-x509-name" if server_name.is_none() && tokens.len() >= 2 => {
                let name = tokens[1].trim_matches('"').trim_matches('\'').to_string();
                server_name = Some(name);
            }
            "remote-cert-tls" if server_name.is_none() && tokens.len() >= 2 => {
                let name = tokens[1].trim_matches('"').trim_matches('\'').to_string();
                server_name = Some(name);
            }
            "tun-mtu" | "link-mtu" | "mtu" if ovpn_mtu.is_none() && tokens.len() >= 2 => {
                if let Ok(m) = tokens[1].parse::<u32>() {
                    ovpn_mtu = Some(m);
                }
            }
            _ => {}
        }
    }

    let server = server.ok_or_else(|| {
        ProfileError::InvalidOvpn("Missing 'remote' server address in ovpn config".to_string())
    })?;
    let port = port.unwrap_or(1194);

    let name = default_name
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("OpenVPN {}:{}", server, port));

    let auth = auth.or_else(|| {
        if let Some(ref c) = cipher {
            if c.to_uppercase().contains("CBC") {
                Some("SHA1".to_string())
            } else {
                None
            }
        } else {
            None
        }
    });

    let config = OpenvpnConfig {
        proto,
        username,
        password,
        ca_cert,
        client_cert,
        client_key,
        cipher,
        comp_lzo,
        tls_auth,
        tls_crypt,
        auth_user_pass_required,
        raw_ovpn: Some(content.to_string()),
        auth,
        server_name,
        has_password: false,
        has_client_key: false,
    };

    Ok(Profile {
        id: Uuid::new_v4().to_string(),
        name,
        server,
        port,
        protocol: ProtocolConfig::Openvpn(config),
        latency_ms: None,
        only_network_resources: false,
        mtu: ovpn_mtu,
        subscription_id: None,
    })
}

/// Extracts any IPv4 routes specified in `route` or `iroute` directives in an OpenVPN config.
pub fn extract_ovpn_routes(raw_ovpn: &str) -> Vec<String> {
    let mut routes = Vec::new();
    for line in raw_ovpn.lines() {
        let clean = line
            .trim()
            .trim_start_matches('#')
            .trim_start_matches(';')
            .trim();
        let tokens: Vec<&str> = clean.split_whitespace().collect();
        if tokens.len() >= 2
            && (tokens[0].eq_ignore_ascii_case("route") || tokens[0].eq_ignore_ascii_case("iroute"))
        {
            let ip_str = tokens[1];
            if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                if tokens.len() >= 3 {
                    if let Ok(mask) = tokens[2].parse::<std::net::Ipv4Addr>() {
                        let prefix = u32::from_be_bytes(mask.octets()).count_ones();
                        let cidr = format!("{}/{}", ip, prefix);
                        if !routes.contains(&cidr) {
                            routes.push(cidr);
                        }
                        continue;
                    }
                }
                let cidr = format!("{}/32", ip);
                if !routes.contains(&cidr) {
                    routes.push(cidr);
                }
            }
        }
    }
    routes
}

pub fn parse_ovpn_file(path: &std::path::Path) -> Result<Profile, ProfileError> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| ProfileError::InvalidOvpn(format!("Failed to read ovpn file: {}", e)))?;
    let base_dir = path.parent();
    let default_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty());
    parse_ovpn(&content, base_dir, default_name)
}

#[derive(Clone, Default)]
pub struct ProfileManager {
    profiles: Arc<RwLock<Vec<Profile>>>,
}

impl ProfileManager {
    pub fn new(initial: Vec<Profile>) -> Self {
        Self {
            profiles: Arc::new(RwLock::new(initial)),
        }
    }

    pub fn list(&self) -> Vec<Profile> {
        self.profiles.read().map(|l| l.clone()).unwrap_or_default()
    }

    pub fn get(&self, id: &str) -> Option<Profile> {
        self.profiles
            .read()
            .ok()?
            .iter()
            .find(|p| p.id == id)
            .cloned()
    }

    pub fn add(&self, profile: Profile) {
        if let Ok(mut list) = self.profiles.write() {
            list.push(profile);
        }
    }

    pub fn import_uri(&self, uri: &str) -> Result<Profile, ProfileError> {
        let profile = parse_profile_uri(uri)?;
        self.add(profile.clone());
        Ok(profile)
    }

    pub fn import_ovpn_file(&self, path: &std::path::Path) -> Result<Profile, ProfileError> {
        let profile = parse_ovpn_file(path)?;
        self.add(profile.clone());
        Ok(profile)
    }

    pub fn import_ovpn_content(
        &self,
        content: &str,
        base_dir: Option<&std::path::Path>,
        name: Option<&str>,
    ) -> Result<Profile, ProfileError> {
        let profile = parse_ovpn(content, base_dir, name)?;
        self.add(profile.clone());
        Ok(profile)
    }

    pub fn update(&self, mut profile: Profile) -> Result<(), ProfileError> {
        profile.name = profile.name.trim().to_string();
        if profile.name.is_empty() {
            profile.name = format!("{}:{}", profile.server.trim(), profile.port);
        }
        profile.server = profile.server.trim().to_string();
        if let ProtocolConfig::Vless(ref mut cfg) = profile.protocol {
            cfg.uuid = cfg.uuid.trim().to_string();
            cfg.flow = cfg
                .flow
                .as_ref()
                .map(|f| f.trim().to_string())
                .filter(|f| !f.is_empty());
            cfg.sni = cfg
                .sni
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            cfg.network = cfg
                .network
                .as_ref()
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty());
            cfg.fingerprint = cfg
                .fingerprint
                .as_ref()
                .map(|fp| fp.trim().to_string())
                .filter(|fp| !fp.is_empty());
            cfg.public_key = cfg
                .public_key
                .as_ref()
                .map(|k| k.trim().to_string())
                .filter(|k| !k.is_empty());
            cfg.short_id = cfg
                .short_id
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        } else if let ProtocolConfig::Ssh(ref mut cfg) = profile.protocol {
            cfg.user = cfg.user.trim().to_string();
            cfg.password = cfg.password.as_ref().filter(|p| !p.is_empty()).cloned();
            cfg.private_key = cfg
                .private_key
                .as_ref()
                .map(|k| k.trim().to_string())
                .filter(|k| !k.is_empty());
            cfg.private_key_path = cfg
                .private_key_path
                .as_ref()
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty());
            cfg.private_key_passphrase = cfg
                .private_key_passphrase
                .as_ref()
                .filter(|p| !p.is_empty())
                .cloned();
            cfg.client_version = cfg
                .client_version
                .as_ref()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty());
        }
        profile.validate()?;

        let mut list = self
            .profiles
            .write()
            .map_err(|_| ProfileError::NotFound("Lock error".to_string()))?;
        if let Some(existing) = list.iter_mut().find(|p| p.id == profile.id) {
            *existing = profile;
            Ok(())
        } else {
            Err(ProfileError::NotFound(profile.id))
        }
    }

    pub fn set_only_network_resources(
        &self,
        id: &str,
        only_network: bool,
    ) -> Result<Profile, ProfileError> {
        let mut list = self
            .profiles
            .write()
            .map_err(|_| ProfileError::NotFound("Lock error".to_string()))?;
        if let Some(existing) = list.iter_mut().find(|p| p.id == id) {
            existing.only_network_resources = only_network;
            Ok(existing.clone())
        } else {
            Err(ProfileError::NotFound(id.to_string()))
        }
    }

    pub fn delete(&self, id: &str) -> Result<Profile, ProfileError> {
        let mut list = self
            .profiles
            .write()
            .map_err(|_| ProfileError::NotFound("Lock error".to_string()))?;
        if let Some(pos) = list.iter().position(|p| p.id == id) {
            Ok(list.remove(pos))
        } else {
            Err(ProfileError::NotFound(id.to_string()))
        }
    }

    pub fn set_profiles(&self, profiles: Vec<Profile>) {
        if let Ok(mut list) = self.profiles.write() {
            *list = profiles;
        }
    }

    /// Replaces all profiles belonging to `sub_id` with `new_profiles`, preserving order
    /// (inserting the new profiles where the first old profile was, or at the end).
    pub fn replace_subscription_profiles(&self, sub_id: &str, new_profiles: Vec<Profile>) {
        if let Ok(mut list) = self.profiles.write() {
            let first_idx = list
                .iter()
                .position(|p| p.subscription_id.as_deref() == Some(sub_id));
            list.retain(|p| p.subscription_id.as_deref() != Some(sub_id));
            let insert_at = first_idx.unwrap_or(list.len()).min(list.len());
            list.splice(insert_at..insert_at, new_profiles);
        }
    }

    pub fn remove_by_subscription(&self, sub_id: &str) -> Vec<String> {
        let mut removed_ids = Vec::new();
        if let Ok(mut list) = self.profiles.write() {
            list.retain(|p| {
                if p.subscription_id.as_deref() == Some(sub_id) {
                    removed_ids.push(p.id.clone());
                    false
                } else {
                    true
                }
            });
        }
        removed_ids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_vless_reality() {
        let uri = "vless://b831381d-6324-4d53-ad4f-8cda98b3f811@example.com:443?security=reality&sni=test.com&fp=chrome&pbk=enlGdIoYJfgX5TRxi5iQnDDFG-6TVwrPLtj00OdXvlM&sid=1234&flow=xtls-rprx-vision&type=tcp#MyRealityServer";
        let profile = parse_profile_uri(uri).expect("Should parse VLESS Reality URI");
        assert_eq!(profile.name, "MyRealityServer");
        assert_eq!(profile.server, "example.com");
        assert_eq!(profile.port, 443);
        match profile.protocol {
            ProtocolConfig::Vless(cfg) => {
                assert_eq!(cfg.uuid, "b831381d-6324-4d53-ad4f-8cda98b3f811");
                assert!(cfg.reality);
                assert!(cfg.tls);
                assert_eq!(cfg.sni, Some("test.com".to_string()));
                assert_eq!(cfg.fingerprint, Some("chrome".to_string()));
                assert_eq!(
                    cfg.public_key,
                    Some("enlGdIoYJfgX5TRxi5iQnDDFG-6TVwrPLtj00OdXvlM".to_string())
                );
                assert_eq!(cfg.flow, Some("xtls-rprx-vision".to_string()));
            }
            _ => panic!("Expected Vless config"),
        }
    }

    #[test]
    fn test_parse_valid_shadowsocks_sip002() {
        let creds = STANDARD.encode("chacha20-ietf-poly1305:mypassword123");
        let uri = format!("ss://{}@1.2.3.4:8388#MyShadowsocks", creds);
        let profile = parse_profile_uri(&uri).expect("Should parse SIP002 Shadowsocks URI");
        assert_eq!(profile.name, "MyShadowsocks");
        assert_eq!(profile.server, "1.2.3.4");
        assert_eq!(profile.port, 8388);
        match profile.protocol {
            ProtocolConfig::Shadowsocks(cfg) => {
                assert_eq!(cfg.method, "chacha20-ietf-poly1305");
                assert_eq!(cfg.password, "mypassword123");
            }
            _ => panic!("Expected Shadowsocks config"),
        }
    }

    #[test]
    fn test_parse_valid_shadowsocks_2022_multi_user() {
        let uri = "ss://2022-blake3-aes-256-gcm:eJLKUbnWBkXSgMfvFhOkm8kwNPl276dlduExy7WRDdY%3D%3Akuud4PF5VKYiaspCvsZ4qNaqZGI4MAQkNM8AaIKtT%2Fg%3D@jools.com.ru:39674#z041uzf1";
        let profile = parse_profile_uri(uri).expect("Should parse Shadowsocks 2022 multi-user URI");
        assert_eq!(profile.name, "z041uzf1");
        assert_eq!(profile.server, "jools.com.ru");
        assert_eq!(profile.port, 39674);
        match profile.protocol {
            ProtocolConfig::Shadowsocks(cfg) => {
                assert_eq!(cfg.method, "2022-blake3-aes-256-gcm");
                assert_eq!(
                    cfg.password,
                    "eJLKUbnWBkXSgMfvFhOkm8kwNPl276dlduExy7WRDdY=:kuud4PF5VKYiaspCvsZ4qNaqZGI4MAQkNM8AaIKtT/g="
                );
            }
            _ => panic!("Expected Shadowsocks config"),
        }
    }

    #[test]
    fn test_parse_valid_shadowsocks_plain_sip002() {
        let uri = "ss://aes-128-gcm:plainpassword@myhost.net:8388#PlainSS";
        let profile = parse_profile_uri(uri).expect("Should parse plain SIP002 Shadowsocks URI");
        assert_eq!(profile.name, "PlainSS");
        assert_eq!(profile.server, "myhost.net");
        assert_eq!(profile.port, 8388);
        match profile.protocol {
            ProtocolConfig::Shadowsocks(cfg) => {
                assert_eq!(cfg.method, "aes-128-gcm");
                assert_eq!(cfg.password, "plainpassword");
            }
            _ => panic!("Expected Shadowsocks config"),
        }
    }

    #[test]
    fn test_parse_valid_shadowsocks_legacy() {
        let payload = STANDARD.encode("aes-256-gcm:pass123@ss.example.org:9000");
        let uri = format!("ss://{}#LegacySS", payload);
        let profile = parse_profile_uri(&uri).expect("Should parse legacy Shadowsocks URI");
        assert_eq!(profile.name, "LegacySS");
        assert_eq!(profile.server, "ss.example.org");
        assert_eq!(profile.port, 9000);
        match profile.protocol {
            ProtocolConfig::Shadowsocks(cfg) => {
                assert_eq!(cfg.method, "aes-256-gcm");
                assert_eq!(cfg.password, "pass123");
            }
            _ => panic!("Expected Shadowsocks config"),
        }
    }

    #[test]
    fn test_reject_invalid_vless_uuid() {
        let uri = "vless://not-a-uuid@example.com:443#Test";
        let res = parse_profile_uri(uri);
        assert!(matches!(res, Err(ProfileError::InvalidUuid(_))));
    }

    #[test]
    fn test_reject_invalid_scheme() {
        let uri = "vmess://eyJhZGQiOiIxLjIuMy40In0=";
        let res = parse_profile_uri(uri);
        assert!(matches!(res, Err(ProfileError::UnsupportedScheme(_))));
    }

    #[test]
    fn test_reject_empty_uri() {
        let res = parse_profile_uri("   ");
        assert!(matches!(res, Err(ProfileError::InvalidUri(_))));
    }

    #[test]
    fn test_profile_manager_crud() {
        let mgr = ProfileManager::default();
        let uri = "vless://b831381d-6324-4d53-ad4f-8cda98b3f811@example.com:443#Server1";
        let p1 = mgr.import_uri(uri).unwrap();
        assert_eq!(mgr.list().len(), 1);

        // Update name
        let mut p1_mod = p1.clone();
        p1_mod.name = "Renamed Server".to_string();
        mgr.update(p1_mod.clone()).unwrap();
        assert_eq!(mgr.get(&p1.id).unwrap().name, "Renamed Server");

        // Update server IP/host and flow
        let mut p1_mod2 = mgr.get(&p1.id).unwrap();
        p1_mod2.server = "192.168.1.100".to_string();
        if let ProtocolConfig::Vless(ref mut cfg) = p1_mod2.protocol {
            cfg.flow = Some("xtls-rprx-vision".to_string());
        }
        mgr.update(p1_mod2).unwrap();

        let updated = mgr.get(&p1.id).unwrap();
        assert_eq!(updated.server, "192.168.1.100");
        if let ProtocolConfig::Vless(ref cfg) = updated.protocol {
            assert_eq!(cfg.flow, Some("xtls-rprx-vision".to_string()));
        } else {
            panic!("Expected Vless protocol");
        }

        // Setting empty flow string converts to None
        let mut p1_mod3 = updated.clone();
        if let ProtocolConfig::Vless(ref mut cfg) = p1_mod3.protocol {
            cfg.flow = Some("   ".to_string());
        }
        mgr.update(p1_mod3).unwrap();
        let updated2 = mgr.get(&p1.id).unwrap();
        if let ProtocolConfig::Vless(ref cfg) = updated2.protocol {
            assert_eq!(cfg.flow, None);
        }

        // Updating with invalid server or port fails
        let mut invalid_profile = updated2.clone();
        invalid_profile.server = "  ".to_string();
        assert!(mgr.update(invalid_profile).is_err());

        mgr.delete(&p1.id).unwrap();
        assert_eq!(mgr.list().len(), 0);
    }

    #[test]
    fn test_parse_user_ovpn_with_external_files() {
        let temp_dir = tempfile::tempdir().unwrap();
        let base_path = temp_dir.path();

        let ca_file = base_path.join("ca.crt");
        let cert_file = base_path.join("nosyrev26.crt");
        let key_file = base_path.join("nosyrev26.key");

        std::fs::write(
            &ca_file,
            "-----BEGIN CERTIFICATE-----\nCA_CONTENT\n-----END CERTIFICATE-----",
        )
        .unwrap();
        std::fs::write(
            &cert_file,
            "-----BEGIN CERTIFICATE-----\nCERT_CONTENT\n-----END CERTIFICATE-----",
        )
        .unwrap();
        std::fs::write(
            &key_file,
            "-----BEGIN PRIVATE KEY-----\nKEY_CONTENT\n-----END PRIVATE KEY-----",
        )
        .unwrap();

        let ovpn_content = r#"
client
dev tun
proto udp
# Адрес и порт сервера
remote 195.122.253.130 12345
# Ключи должны лежать в папке с конфигом
ca ca.crt
cert nosyrev26.crt
key nosyrev26.key
# remote-cert-tls server
cipher AES-256-CBC
nobind
comp-lzo
persist-key
persist-tun
verb 3
#iroute 192.168.100.0 255.255.254.0
"#;

        let ovpn_file = base_path.join("client.ovpn");
        std::fs::write(&ovpn_file, ovpn_content).unwrap();

        let profile = parse_ovpn_file(&ovpn_file).expect("Should parse user's OpenVPN file");
        assert_eq!(profile.name, "client");
        assert_eq!(profile.server, "195.122.253.130");
        assert_eq!(profile.port, 12345);

        match profile.protocol {
            ProtocolConfig::Openvpn(cfg) => {
                assert_eq!(cfg.proto, "udp");
                assert_eq!(cfg.cipher, Some("AES-256-CBC".to_string()));
                assert!(cfg.comp_lzo);
                assert!(cfg.ca_cert.unwrap().contains("CA_CONTENT"));
                assert!(cfg.client_cert.unwrap().contains("CERT_CONTENT"));
                assert!(cfg.client_key.unwrap().contains("KEY_CONTENT"));
            }
            _ => panic!("Expected Openvpn config"),
        }
    }

    #[test]
    fn test_parse_ovpn_with_inline_blocks() {
        let ovpn_content = r#"
client
dev tun
proto tcp
remote vpn.example.com 443
cipher AES-128-GCM
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
INLINE_CA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
INLINE_CERT
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
INLINE_KEY
-----END PRIVATE KEY-----
</key>
"#;

        let profile = parse_ovpn(ovpn_content, None, Some("Corporate VPN")).unwrap();
        assert_eq!(profile.name, "Corporate VPN");
        assert_eq!(profile.server, "vpn.example.com");
        assert_eq!(profile.port, 443);

        match profile.protocol {
            ProtocolConfig::Openvpn(cfg) => {
                assert_eq!(cfg.proto, "tcp");
                assert_eq!(cfg.cipher, Some("AES-128-GCM".to_string()));
                assert!(cfg.auth_user_pass_required);
                assert!(cfg.ca_cert.unwrap().contains("INLINE_CA"));
                assert!(cfg.client_cert.unwrap().contains("INLINE_CERT"));
                assert!(cfg.client_key.unwrap().contains("INLINE_KEY"));
            }
            _ => panic!("Expected Openvpn config"),
        }
    }

    #[test]
    fn test_reject_tap_mode() {
        let ovpn_content = "dev tap\nremote 1.2.3.4 1194";
        let res = parse_ovpn(ovpn_content, None, None);
        assert!(matches!(res, Err(ProfileError::InvalidOvpn(_))));
    }

    #[test]
    fn test_reject_missing_remote() {
        let ovpn_content = "dev tun\nproto udp";
        let res = parse_ovpn(ovpn_content, None, None);
        assert!(matches!(res, Err(ProfileError::InvalidOvpn(_))));
    }

    #[test]
    fn test_parse_ovpn_auth_and_server_name() {
        let ovpn_content = r#"
client
dev tun
proto udp
remote 195.122.253.130 12345
cipher AES-256-CBC
remote-cert-tls server
"#;
        let profile = parse_ovpn(ovpn_content, None, None).unwrap();
        match profile.protocol {
            ProtocolConfig::Openvpn(cfg) => {
                assert_eq!(cfg.auth, Some("SHA1".to_string()));
                assert_eq!(cfg.server_name, Some("server".to_string()));
            }
            _ => panic!("Expected Openvpn config"),
        }

        let ovpn_custom = r#"
client
dev tun
proto udp
remote vpn.corp.local 1194
cipher AES-128-GCM
auth SHA256
verify-x509-name "my-vpn-server" name
"#;
        let profile2 = parse_ovpn(ovpn_custom, None, None).unwrap();
        match profile2.protocol {
            ProtocolConfig::Openvpn(cfg) => {
                assert_eq!(cfg.auth, Some("SHA256".to_string()));
                assert_eq!(cfg.server_name, Some("my-vpn-server".to_string()));
            }
            _ => panic!("Expected Openvpn config"),
        }
    }

    #[test]
    fn test_parse_mtu_from_profiles() {
        // VLESS with mtu query param
        let vless_uri = "vless://a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d@vpn.example.com:443?security=reality&sni=cdn.example.org&pbk=enlGdIoYJfgX5TRxi5iQnDDFG-6TVwrPLtj00OdXvlM&sid=abcd1234&mtu=1400#Node1";
        let vless_prof = parse_profile_uri(vless_uri).unwrap();
        assert_eq!(vless_prof.mtu, Some(1400));

        // Shadowsocks with mtu query param
        let ss_uri = "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206czdZTFpOMGVyaVJENXE1aFlyMHROZz09@ss.example.com:8388?mtu=1360#MySS";
        let ss_prof = parse_profile_uri(ss_uri).unwrap();
        assert_eq!(ss_prof.mtu, Some(1360));

        // OpenVPN with tun-mtu
        let ovpn = "client\ndev tun\nremote 1.2.3.4 1194\ntun-mtu 1420\n";
        let ovpn_prof = parse_ovpn(ovpn, None, None).unwrap();
        assert_eq!(ovpn_prof.mtu, Some(1420));
    }

    #[test]
    fn test_parse_ssh_uri_basic_and_full() {
        let basic =
            parse_profile_uri("ssh://root@185.227.174.2").expect("Should parse basic SSH URI");
        assert_eq!(basic.server, "185.227.174.2");
        assert_eq!(basic.port, 22);
        assert_eq!(basic.name, "root@185.227.174.2");
        match basic.protocol {
            ProtocolConfig::Ssh(cfg) => {
                assert_eq!(cfg.user, "root");
                assert_eq!(cfg.password, None);
            }
            _ => panic!("Expected SSH protocol"),
        }

        let full = parse_profile_uri("ssh://admin:p%40ssword@185.227.174.2:2222?mtu=1380#MySSH")
            .expect("Should parse full SSH URI");
        assert_eq!(full.server, "185.227.174.2");
        assert_eq!(full.port, 2222);
        assert_eq!(full.name, "MySSH");
        assert_eq!(full.mtu, Some(1380));
        match full.protocol {
            ProtocolConfig::Ssh(cfg) => {
                assert_eq!(cfg.user, "admin");
                assert_eq!(cfg.password.as_deref(), Some("p@ssword"));
            }
            _ => panic!("Expected SSH protocol"),
        }
    }

    #[test]
    fn test_ssh_profile_validation() {
        let missing_auth = Profile::new_ssh(
            "Test SSH".to_string(),
            "185.227.174.2".to_string(),
            22,
            SshConfig {
                user: "root".to_string(),
                password: None,
                private_key: None,
                private_key_path: None,
                private_key_passphrase: None,
                host_key: None,
                client_version: None,
                has_password: false,
                has_private_key: false,
                has_passphrase: false,
            },
        );
        assert!(matches!(
            missing_auth.validate(),
            Err(ProfileError::MissingParameter(_))
        ));

        let with_pwd = Profile::new_ssh(
            "Test SSH".to_string(),
            "185.227.174.2".to_string(),
            22,
            SshConfig {
                user: "root".to_string(),
                password: Some("secret".to_string()),
                private_key: None,
                private_key_path: None,
                private_key_passphrase: None,
                host_key: None,
                client_version: None,
                has_password: false,
                has_private_key: false,
                has_passphrase: false,
            },
        );
        assert!(with_pwd.validate().is_ok());
    }

    #[test]
    fn test_parse_vless_uri_with_finalmask_fragment() {
        let uri = "vless://b831381d-6324-4d53-ad4f-8cda98b3f811@45.145.40.13:443?encryption=none&security=reality&type=tcp&flow=xtls-rprx-vision&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22fragment%22%2C%22settings%22%3A%7B%22packets%22%3A%22tlshello%22%2C%22lengths%22%3A%5B%2210-20%22%5D%7D%7D%5D%7D&sni=192.0.2.1&fp=firefox&pbk=testpbk123&sid=abcd#Germany";
        let profile = parse_profile_uri(uri).expect("should parse VLESS URI with fm");
        assert!(!profile.requires_xray());
        match profile.protocol {
            ProtocolConfig::Vless(cfg) => {
                assert!(cfg.tls_fragment);
                assert_eq!(cfg.sni.as_deref(), Some("192.0.2.1"));
                assert_eq!(cfg.fingerprint.as_deref(), Some("firefox"));
            }
            _ => panic!("Expected Vless protocol"),
        }

        let uri_no_fm = "vless://b831381d-6324-4d53-ad4f-8cda98b3f811@144.31.1.213:443?security=reality&type=tcp&flow=xtls-rprx-vision&sni=edge-pl.mirrorgrid.net&fp=firefox&pbk=testpbk123&sid=abcd#Poland";
        let profile_no_fm =
            parse_profile_uri(uri_no_fm).expect("should parse VLESS URI without fm");
        match profile_no_fm.protocol {
            ProtocolConfig::Vless(cfg) => {
                assert!(!cfg.tls_fragment);
                assert!(!cfg.requires_xray());
            }
            _ => panic!("Expected Vless protocol"),
        }
    }

    #[test]
    fn test_parse_vless_uri_with_encryption_and_header_custom_finalmask() {
        let uri = "vless://b831381d-6324-4d53-ad4f-8cda98b3f811@185.93.33.33:554?encryption=mlkem768x25519plus.random.0rtt.TESTKEY1234567890&security=none&type=tcp&headerType=none&flow=xtls-rprx-vision&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22header-custom%22%2C%22settings%22%3A%7B%22clients%22%3A%5B%5B%7B%22type%22%3A%22hex%22%2C%22packet%22%3A%224f5054494f4e53%22%7D%5D%5D%7D%7D%5D%7D#Gemini";
        let profile = parse_profile_uri(uri).expect("should parse VLESS Encryption URI");
        assert!(profile.requires_xray());
        match profile.protocol {
            ProtocolConfig::Vless(cfg) => {
                assert!(!cfg.tls);
                assert!(!cfg.reality);
                assert!(!cfg.tls_fragment);
                assert_eq!(cfg.flow.as_deref(), Some("xtls-rprx-vision"));
                assert_eq!(
                    cfg.encryption.as_deref(),
                    Some("mlkem768x25519plus.random.0rtt.TESTKEY1234567890")
                );
                assert!(cfg
                    .finalmask
                    .as_deref()
                    .unwrap_or("")
                    .contains("header-custom"));
                assert!(cfg.requires_xray());
            }
            _ => panic!("Expected Vless protocol"),
        }
    }
}
