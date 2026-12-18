use super::{ensure_executable, normalize_path, CoreError};
use crate::profiles::{Profile, ProtocolConfig};
use serde_json::json;
use std::net::TcpListener;
use std::path::{Path, PathBuf};

/// Describes a profile that will be served by the local Xray sidecar
/// over a loopback SOCKS5 bridge (`127.0.0.1:<local_port>`).
pub struct XrayBridgeTarget<'a> {
    pub tag: &'a str,
    pub profile: &'a Profile,
    pub local_port: u16,
}

/// Allocates an ephemeral free TCP port on `127.0.0.1` for the local SOCKS5 bridge.
pub fn pick_free_loopback_port() -> Result<u16, CoreError> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port())
}

/// Locates the `xray` / `xray.exe` binary across bundled resources, sibling
/// directories of `sing-box`, standard package locations, and `PATH`.
pub fn find_xray_binary(
    resource_dir: Option<&Path>,
    singbox_path: Option<&Path>,
) -> Option<PathBuf> {
    let exe_name = if cfg!(target_os = "windows") {
        "xray.exe"
    } else {
        "xray"
    };

    // 1. Sibling of the active sing-box binary (covers bundled, installed, portable, and dev)
    if let Some(sb_path) = singbox_path {
        if let Some(parent) = sb_path.parent() {
            let sibling = parent.join(exe_name);
            if sibling.exists() {
                ensure_executable(&sibling);
                return Some(normalize_path(&sibling));
            }
        }
    }

    // 2. Official Tauri resource directory
    if let Some(res_dir) = resource_dir {
        let candidates = [
            res_dir.join("bin").join(exe_name),
            res_dir.join(exe_name),
            res_dir.join("_up_").join("bin").join(exe_name),
        ];
        for candidate in candidates {
            if candidate.exists() {
                ensure_executable(&candidate);
                return Some(normalize_path(&candidate));
            }
        }
    }

    // 3. Locations relative to current executable
    if let Ok(current_exe) = std::env::current_exe() {
        let clean_current_exe = normalize_path(&current_exe);
        if let Some(parent) = clean_current_exe.parent() {
            let mut candidates = vec![
                parent.join(exe_name),
                parent.join("bin").join(exe_name),
                parent.join("resources").join(exe_name),
                parent.join("resources").join("bin").join(exe_name),
                parent.join("_up_").join("bin").join(exe_name),
                parent.join("_up_").join(exe_name),
            ];

            if let Some(grandparent) = parent.parent() {
                candidates.push(grandparent.join("Resources").join("bin").join(exe_name));
                candidates.push(grandparent.join("Resources").join(exe_name));
                candidates.push(
                    grandparent
                        .join("Resources")
                        .join("_up_")
                        .join("bin")
                        .join(exe_name),
                );
                candidates.push(
                    grandparent
                        .join("lib")
                        .join("rustybox")
                        .join("bin")
                        .join(exe_name),
                );
                candidates.push(
                    grandparent
                        .join("lib")
                        .join("RustyBox")
                        .join("bin")
                        .join(exe_name),
                );
                candidates.push(grandparent.join("lib").join("rustybox").join(exe_name));
                candidates.push(grandparent.join("lib").join("RustyBox").join(exe_name));
                candidates.push(
                    grandparent
                        .join("share")
                        .join("rustybox")
                        .join("bin")
                        .join(exe_name),
                );
                candidates.push(
                    grandparent
                        .join("share")
                        .join("RustyBox")
                        .join("bin")
                        .join(exe_name),
                );

                if let Some(greatgrandparent) = grandparent.parent() {
                    candidates.push(greatgrandparent.join("bin").join(exe_name));
                }
            }

            for candidate in candidates {
                if candidate.exists() {
                    ensure_executable(&candidate);
                    return Some(normalize_path(&candidate));
                }
            }
        }
    }

    // 4. Platform standard package / bundle locations
    #[cfg(target_os = "linux")]
    {
        let linux_system_candidates = [
            PathBuf::from("/usr/lib/rustybox/bin").join(exe_name),
            PathBuf::from("/usr/lib/RustyBox/bin").join(exe_name),
            PathBuf::from("/usr/lib/rustybox").join(exe_name),
            PathBuf::from("/usr/lib/RustyBox").join(exe_name),
            PathBuf::from("/usr/share/rustybox/bin").join(exe_name),
            PathBuf::from("/usr/share/RustyBox/bin").join(exe_name),
            PathBuf::from("/opt/rustybox/bin").join(exe_name),
            PathBuf::from("/opt/RustyBox/bin").join(exe_name),
        ];
        for candidate in linux_system_candidates {
            if candidate.exists() {
                ensure_executable(&candidate);
                return Some(normalize_path(&candidate));
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let macos_system_candidates = [
            PathBuf::from("/Applications/RustyBox.app/Contents/Resources/bin").join(exe_name),
            PathBuf::from("/Applications/RustyBox.app/Contents/Resources").join(exe_name),
            PathBuf::from("/opt/homebrew/bin").join(exe_name),
            PathBuf::from("/usr/local/bin").join(exe_name),
        ];
        for candidate in macos_system_candidates {
            if candidate.exists() {
                ensure_executable(&candidate);
                return Some(normalize_path(&candidate));
            }
        }
    }

    // 5. Working directory / project root candidates (dev mode)
    let local_bin = PathBuf::from("bin").join(exe_name);
    if local_bin.exists() {
        ensure_executable(&local_bin);
        return Some(normalize_path(&local_bin));
    }
    let local_root = PathBuf::from(exe_name);
    if local_root.exists() {
        ensure_executable(&local_root);
        return Some(normalize_path(&local_root));
    }

    // 6. System PATH as last resort
    if let Ok(path) = which::which(exe_name) {
        return Some(normalize_path(&path));
    }

    None
}

/// Generates an Xray-core JSON configuration exposing one loopback SOCKS5
/// inbound per target profile and routing each inbound to its VLESS outbound.
pub fn generate_xray_config(
    targets: &[XrayBridgeTarget<'_>],
    log_level: &str,
) -> Result<serde_json::Value, CoreError> {
    if targets.is_empty() {
        return Err(CoreError::ValidationFailed(
            "Xray config generation requires at least one target profile".to_string(),
        ));
    }

    let xray_log_level = match log_level.trim().to_ascii_lowercase().as_str() {
        "trace" | "debug" => "debug",
        "info" => "info",
        _ => "warning",
    };

    let mut inbounds = Vec::with_capacity(targets.len());
    let mut outbounds = Vec::with_capacity(targets.len() + 1);
    let mut rules = Vec::with_capacity(targets.len());

    for target in targets {
        let inbound_tag = format!("socks-{}", target.tag);
        inbounds.push(json!({
            "tag": inbound_tag,
            "listen": "127.0.0.1",
            "port": target.local_port,
            "protocol": "socks",
            "settings": {
                "auth": "noauth",
                "udp": true,
                "ip": "127.0.0.1"
            }
        }));

        let outbound = build_xray_vless_outbound(target.profile, target.tag)?;
        outbounds.push(outbound);

        rules.push(json!({
            "type": "field",
            "inboundTag": [inbound_tag],
            "outboundTag": target.tag
        }));
    }

    outbounds.push(json!({
        "tag": "direct",
        "protocol": "freedom"
    }));

    Ok(json!({
        "log": {
            "loglevel": xray_log_level
        },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules
        }
    }))
}

fn build_xray_vless_outbound(profile: &Profile, tag: &str) -> Result<serde_json::Value, CoreError> {
    let ProtocolConfig::Vless(cfg) = &profile.protocol else {
        return Err(CoreError::ValidationFailed(format!(
            "Profile '{}' does not use VLESS protocol for Xray bridge",
            profile.name
        )));
    };

    let encryption = cfg
        .encryption
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("none");

    let mut user = json!({
        "id": cfg.uuid,
        "encryption": encryption
    });
    if let Some(ref flow) = cfg.flow {
        let trimmed = flow.trim();
        if !trimmed.is_empty() {
            user["flow"] = json!(trimmed);
        }
    }

    let network = cfg
        .network
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("tcp")
        .to_ascii_lowercase();

    let security = if cfg.reality {
        "reality"
    } else if cfg.tls {
        "tls"
    } else {
        "none"
    };

    let mut stream_settings = json!({
        "network": network,
        "security": security
    });

    if cfg.reality {
        let server_name = cfg
            .sni
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(profile.server.as_str());
        let fingerprint = cfg
            .fingerprint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("chrome");
        let public_key = cfg.public_key.as_deref().unwrap_or("");
        let short_id = cfg.short_id.as_deref().unwrap_or("");
        let spider_x = cfg
            .spider_x
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("/");

        stream_settings["realitySettings"] = json!({
            "serverName": server_name,
            "fingerprint": fingerprint,
            "publicKey": public_key,
            "shortId": short_id,
            "spiderX": spider_x
        });
    } else if cfg.tls {
        let server_name = cfg
            .sni
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(profile.server.as_str());
        let mut tls_settings = json!({
            "serverName": server_name
        });
        if let Some(ref fp) = cfg.fingerprint {
            if !fp.trim().is_empty() {
                tls_settings["fingerprint"] = json!(fp.trim());
            }
        }
        stream_settings["tlsSettings"] = tls_settings;
    }

    match network.as_str() {
        "ws" => {
            let mut ws_settings = json!({});
            if let Some(ref p) = cfg.path {
                if !p.is_empty() {
                    ws_settings["path"] = json!(p);
                }
            }
            if let Some(ref h) = cfg.host {
                if !h.is_empty() {
                    ws_settings["host"] = json!(h);
                }
            }
            stream_settings["wsSettings"] = ws_settings;
        }
        "grpc" => {
            let mut grpc_settings = json!({});
            if let Some(ref sn) = cfg.service_name {
                if !sn.is_empty() {
                    grpc_settings["serviceName"] = json!(sn);
                }
            }
            stream_settings["grpcSettings"] = grpc_settings;
        }
        "xhttp" | "splithttp" => {
            let mut xhttp_settings = json!({});
            if let Some(ref p) = cfg.path {
                if !p.is_empty() {
                    xhttp_settings["path"] = json!(p);
                }
            }
            if let Some(ref h) = cfg.host {
                if !h.is_empty() {
                    xhttp_settings["host"] = json!(h);
                }
            }
            stream_settings["xhttpSettings"] = xhttp_settings;
        }
        _ => {}
    }

    if let Some(ref fm_str) = cfg.finalmask {
        let trimmed = fm_str.trim();
        if !trimmed.is_empty() {
            let fm_json: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
                CoreError::ValidationFailed(format!(
                    "Invalid finalmask (fm) JSON in profile '{}': {}",
                    profile.name, e
                ))
            })?;
            stream_settings["finalmask"] = fm_json;
        }
    }

    Ok(json!({
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": profile.server,
                    "port": profile.port,
                    "users": [user]
                }
            ]
        },
        "streamSettings": stream_settings
    }))
}

/// Validates an Xray configuration using `xray run -test -c <path>`.
pub fn validate_xray_config(binary: &Path, config: &serde_json::Value) -> Result<(), CoreError> {
    let temp_dir = std::env::temp_dir();
    let temp_config = temp_dir.join(format!("rustybox_xray_check_{}.json", uuid::Uuid::new_v4()));

    let json_str = serde_json::to_string_pretty(config)?;
    crate::secrets::write_secure_file(&temp_config, json_str.as_bytes())?;

    let mut cmd = std::process::Command::new(binary);
    if let Some(parent) = binary.parent() {
        cmd.current_dir(parent);
    }
    cmd.arg("run")
        .arg("-test")
        .arg("-c")
        .arg(&temp_config)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }

    let output = cmd.output();
    let _ = std::fs::remove_file(&temp_config);

    match output {
        Ok(out) => {
            if out.status.success() {
                Ok(())
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                let combined = if stderr.trim().is_empty() {
                    stdout.trim().to_string()
                } else {
                    stderr.trim().to_string()
                };
                Err(CoreError::ValidationFailed(format!(
                    "xray config check failed: {}",
                    combined
                )))
            }
        }
        Err(e) => Err(CoreError::Io(e)),
    }
}

/// Classifies Xray log lines indicating upstream server connectivity failures.
pub fn classify_xray_upstream_error(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    if !lower.contains("failed to dial")
        && !lower.contains("failed to process outbound traffic")
        && !lower.contains("failed to find an available destination")
    {
        return None;
    }

    if lower.contains("i/o timeout") || lower.contains("context deadline exceeded") {
        Some("VPN server is not responding via Xray (dial timeout)".to_string())
    } else if lower.contains("connection refused") {
        Some("VPN server refused the Xray connection".to_string())
    } else if lower.contains("connection reset by peer") {
        Some("Connection reset by VPN server (Xray)".to_string())
    } else if lower.contains("no route to host") || lower.contains("network is unreachable") {
        Some("VPN server is unreachable from the current network (Xray)".to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::parse_profile_uri;

    #[test]
    fn test_generate_xray_config_for_vless_encryption_and_finalmask() {
        let uri = "vless://b831381d-6324-4d53-ad4f-8cda98b3f811@185.93.33.33:554?encryption=mlkem768x25519plus.random.0rtt.2LFHmNazVuq3sA3HxqMZ5TMC97jr8aMpWBg6aWgUDiM&security=none&type=tcp&headerType=none&flow=xtls-rprx-vision&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22header-custom%22%2C%22settings%22%3A%7B%22clients%22%3A%5B%5B%7B%22type%22%3A%22hex%22%2C%22packet%22%3A%224f5054494f4e53202a20525453502f312e300d0a435365713a20310d0a0d0a%22%7D%5D%5D%2C%22servers%22%3A%5B%5B%7B%22type%22%3A%22hex%22%2C%22packet%22%3A%22525453502f312e3020323030204f4b0d0a435365713a20310d0a0d0a%22%7D%5D%5D%7D%7D%5D%7D#Gemini";
        let profile = parse_profile_uri(uri).expect("should parse Gemini URI");
        assert!(profile.requires_xray());

        let targets = [XrayBridgeTarget {
            tag: "proxy",
            profile: &profile,
            local_port: 18080,
        }];
        let cfg = generate_xray_config(&targets, "info").expect("should build xray config");

        assert_eq!(cfg["inbounds"][0]["protocol"], "socks");
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["inbounds"][0]["port"], 18080);
        assert_eq!(cfg["inbounds"][0]["settings"]["udp"], true);
        assert_eq!(cfg["inbounds"][0]["settings"]["ip"], "127.0.0.1");

        let outbound = &cfg["outbounds"][0];
        assert_eq!(outbound["tag"], "proxy");
        assert_eq!(outbound["protocol"], "vless");
        assert_eq!(outbound["settings"]["vnext"][0]["address"], "185.93.33.33");
        assert_eq!(outbound["settings"]["vnext"][0]["port"], 554);
        assert_eq!(
            outbound["settings"]["vnext"][0]["users"][0]["encryption"],
            "mlkem768x25519plus.random.0rtt.2LFHmNazVuq3sA3HxqMZ5TMC97jr8aMpWBg6aWgUDiM"
        );
        assert_eq!(
            outbound["settings"]["vnext"][0]["users"][0]["flow"],
            "xtls-rprx-vision"
        );
        assert_eq!(outbound["streamSettings"]["security"], "none");
        assert_eq!(
            outbound["streamSettings"]["finalmask"]["tcp"][0]["type"],
            "header-custom"
        );

        assert_eq!(cfg["routing"]["rules"][0]["inboundTag"][0], "socks-proxy");
        assert_eq!(cfg["routing"]["rules"][0]["outboundTag"], "proxy");

        // Validate against real xray binary if available on the machine
        if let Some(bin) = find_xray_binary(None, None) {
            let res = validate_xray_config(&bin, &cfg);
            assert!(res.is_ok(), "xray -test validation failed: {:?}", res.err());
        }
    }

    #[test]
    fn test_pick_free_loopback_port() {
        let port = pick_free_loopback_port().expect("should bind ephemeral loopback port");
        assert!(port > 0);
    }
}
