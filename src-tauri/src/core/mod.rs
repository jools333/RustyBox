pub mod xray;

use crate::config::RoutingMode;
use crate::logging::LogManager;
use crate::profiles::{Profile, ProtocolConfig};
use crate::routing::{RoutingRule, RuleAction};
use crate::tun::TunManager;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

#[derive(Error, Debug)]
pub enum CoreError {
    #[error("sing-box binary not found")]
    BinaryNotFound,
    #[error("sing-box check failed: {0}")]
    ValidationFailed(String),
    #[error("sing-box failed to start: {0}")]
    StartFailed(String),
    #[error("Core is already running")]
    AlreadyRunning,
    #[error("Core is not running")]
    NotRunning,
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Failed to serialize config: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Lock error: {0}")]
    Lock(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreStatus {
    pub is_running: bool,
    pub pid: Option<u32>,
    pub version: Option<String>,
    pub binary_path: Option<String>,
}

pub struct CoreProcess {
    pub child: Child,
    pub pid: u32,
    pub config_path: PathBuf,
    pub tun_interface_name: String,
}

pub struct XrayProcess {
    pub child: Child,
    pub pid: u32,
    pub config_path: PathBuf,
}

#[derive(Default)]
struct UpstreamHealth {
    consecutive_errors: u32,
    last_error: Option<String>,
    last_error_at: Option<Instant>,
}

/// Extracts a concise upstream error reason when a sing-box log line indicates
/// that the VPN proxy outbound (`[proxy]` / `[work]`) or `dns-remote` cannot
/// reach the remote server. Ignores `direct` outbound failures.
pub fn classify_upstream_error(line: &str) -> Option<String> {
    if !line.contains("ERROR") {
        return None;
    }

    let is_proxy_outbound =
        line.contains("using outbound/") && (line.contains("[proxy]:") || line.contains("[work]:"));
    let is_proxy_dns = line.contains("dns: exchange failed")
        && (line.contains("dial UDP connection: dial ")
            || line.contains("dial TCP connection: dial "));

    if !is_proxy_outbound && !is_proxy_dns {
        return None;
    }

    if line.contains("i/o timeout") {
        Some("VPN server is not responding (dial timeout)".to_string())
    } else if line.contains("initialize vision:")
        || line.contains("not a valid supported TLS connection")
    {
        Some("Incompatible VLESS profile: Vision flow requires TLS/REALITY".to_string())
    } else if line.contains("connection refused") {
        Some("VPN server refused the connection".to_string())
    } else if line.contains("connection reset by peer") {
        Some("Connection reset by VPN server".to_string())
    } else if line.contains("no route to host") || line.contains("network is unreachable") {
        Some("VPN server is unreachable from the current network".to_string())
    } else {
        None
    }
}

fn record_upstream_error_reason(health: &Arc<Mutex<UpstreamHealth>>, reason: String) {
    if let Ok(mut guard) = health.lock() {
        let now = Instant::now();
        let expired = guard
            .last_error_at
            .map(|t| now.duration_since(t) > Duration::from_secs(30))
            .unwrap_or(true);
        if expired {
            guard.consecutive_errors = 1;
        } else {
            guard.consecutive_errors = guard.consecutive_errors.saturating_add(1);
        }
        guard.last_error = Some(reason);
        guard.last_error_at = Some(now);
    }
}

fn record_upstream_health_line(health: &Arc<Mutex<UpstreamHealth>>, line: &str) {
    if let Some(reason) = classify_upstream_error(line) {
        record_upstream_error_reason(health, reason);
    }
}

fn record_xray_health_line(health: &Arc<Mutex<UpstreamHealth>>, line: &str) {
    if let Some(reason) = xray::classify_xray_upstream_error(line) {
        record_upstream_error_reason(health, reason);
    }
}

#[derive(Clone)]
pub struct CoreManager {
    process: Arc<Mutex<Option<CoreProcess>>>,
    xray_process: Arc<Mutex<Option<XrayProcess>>>,
    custom_binary_path: Arc<Mutex<Option<PathBuf>>>,
    resource_dir: Arc<Mutex<Option<PathBuf>>>,
    cached_version: Arc<Mutex<Option<String>>>,
    recent_output: Arc<Mutex<VecDeque<String>>>,
    xray_recent_output: Arc<Mutex<VecDeque<String>>>,
    last_exit_error: Arc<Mutex<Option<String>>>,
    upstream_health: Arc<Mutex<UpstreamHealth>>,
    log_manager: LogManager,
    tun_manager: TunManager,
    #[cfg(all(feature = "gui", target_os = "android"))]
    app_handle: Arc<Mutex<Option<tauri::AppHandle>>>,
}

/// Strips ANSI terminal escape codes from text (e.g. \x1b[36m, \x1b[0m).
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&next_ch) = chars.peek() {
                    chars.next();
                    if next_ch.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn format_diagnostic_lines(lines: &[String]) -> String {
    let clean: Vec<String> = lines
        .iter()
        .map(|line| strip_ansi(line))
        .map(|line| crate::logging::mask_secrets(&line))
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .collect();

    if clean.is_empty() {
        return String::new();
    }

    // Look for FATAL or ERROR lines first, as they contain the actual root cause
    let error_lines: Vec<&String> = clean
        .iter()
        .filter(|line| line.contains("FATAL") || line.contains("ERROR"))
        .collect();

    if !error_lines.is_empty() {
        let start = error_lines.len().saturating_sub(2);
        error_lines[start..]
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        let start = clean.len().saturating_sub(2);
        clean[start..]
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Maps a sing-box log line to an application log level.
///
/// sing-box writes all of its logs (including INFO) to stderr, so the stream
/// alone is not a reliable level indicator.
fn detect_level(line: &str) -> &'static str {
    if line.contains("FATAL") || line.contains("ERROR") {
        "error"
    } else if line.contains("WARN") {
        "warn"
    } else if line.contains("DEBUG") {
        "debug"
    } else {
        "info"
    }
}

#[cfg(unix)]
pub(crate) fn ensure_executable(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(metadata) = std::fs::metadata(path) {
        let mut perms = metadata.permissions();
        let mode = perms.mode();
        if mode & 0o111 == 0 {
            perms.set_mode(mode | 0o755);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn ensure_executable(_path: &std::path::Path) {}

/// Normalizes a path on Windows by stripping the extended-length verbatim prefix `\\?\`
/// or `\\?\UNC\` so that standard Win32 subprocesses, shell tools, and working directory
/// operations handle it correctly without unexpected parsing errors.
pub fn normalize_path(path: &std::path::Path) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let path_str = path.to_string_lossy();
        if let Some(stripped) = path_str.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{}", stripped));
        }
        if let Some(stripped) = path_str.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    path.to_path_buf()
}

/// Extracts (major, minor, patch) from a version string like "sing-box version 1.14.3" or "v1.14.0".
pub fn parse_version_tuple(version_str: &str) -> Option<(u64, u64, u64)> {
    let ver_part = if let Some(idx) = version_str.find("version ") {
        &version_str[idx + "version ".len()..]
    } else {
        version_str
    };

    let token = ver_part.split_whitespace().next()?;
    let clean = token.strip_prefix('v').unwrap_or(token);
    let num_part = clean.split('-').next().unwrap_or(clean);
    let parts: Vec<&str> = num_part.split('.').collect();
    if parts.len() >= 2 {
        let major = parts[0].parse::<u64>().ok()?;
        let minor = parts[1].parse::<u64>().ok()?;
        let patch = if parts.len() >= 3 {
            parts[2].parse::<u64>().unwrap_or(0)
        } else {
            0
        };
        Some((major, minor, patch))
    } else {
        None
    }
}

/// Validates that the sing-box binary meets the minimum version requirement (>= 1.14.0).
pub fn validate_singbox_version(
    version_str: &str,
    binary_path: &std::path::Path,
) -> Result<(), CoreError> {
    if let Some((major, minor, _)) = parse_version_tuple(version_str) {
        if major < 1 || (major == 1 && minor < 14) {
            return Err(CoreError::ValidationFailed(format!(
                "Incompatible sing-box version detected (found '{}' at {}). RustyBox requires sing-box v1.14.0 or newer. Please use the bundled sing-box or upgrade your system binary.",
                version_str,
                binary_path.display()
            )));
        }
    }
    Ok(())
}

impl CoreManager {
    pub fn new(log_manager: LogManager) -> Self {
        Self {
            process: Arc::new(Mutex::new(None)),
            xray_process: Arc::new(Mutex::new(None)),
            custom_binary_path: Arc::new(Mutex::new(None)),
            resource_dir: Arc::new(Mutex::new(None)),
            cached_version: Arc::new(Mutex::new(None)),
            recent_output: Arc::new(Mutex::new(VecDeque::new())),
            xray_recent_output: Arc::new(Mutex::new(VecDeque::new())),
            last_exit_error: Arc::new(Mutex::new(None)),
            upstream_health: Arc::new(Mutex::new(UpstreamHealth::default())),
            log_manager,
            tun_manager: TunManager::new(),
            #[cfg(all(feature = "gui", target_os = "android"))]
            app_handle: Arc::new(Mutex::new(None)),
        }
    }

    #[cfg(all(feature = "gui", target_os = "android"))]
    pub fn set_app_handle(&self, handle: tauri::AppHandle) {
        if let Ok(mut lock) = self.app_handle.lock() {
            *lock = Some(handle);
        }
    }

    fn reset_upstream_health(&self) {
        if let Ok(mut guard) = self.upstream_health.lock() {
            *guard = UpstreamHealth::default();
        }
    }

    /// Returns a user-facing warning if sing-box is running but repeated
    /// recent proxy dial errors indicate the upstream VPN server is unreachable.
    pub fn get_upstream_warning(&self) -> Option<String> {
        let guard = self.upstream_health.lock().ok()?;
        let last_at = guard.last_error_at?;
        if guard.consecutive_errors >= 3 && last_at.elapsed() <= Duration::from_secs(25) {
            guard.last_error.clone()
        } else {
            None
        }
    }

    fn recent_output_text(&self) -> String {
        self.recent_output
            .lock()
            .map(|recent| {
                let lines: Vec<String> = recent.iter().cloned().collect();
                format_diagnostic_lines(&lines)
            })
            .unwrap_or_default()
    }

    fn xray_recent_output_text(&self) -> String {
        self.xray_recent_output
            .lock()
            .map(|recent| {
                let lines: Vec<String> = recent.iter().cloned().collect();
                format_diagnostic_lines(&lines)
            })
            .unwrap_or_default()
    }

    /// Returns true when the sing-box child process is still alive.
    ///
    /// Also detects a process that exited on its own (TUN setup failure, bad
    /// profile, crash, ...) and records a diagnostic message so the UI does not
    /// keep reporting "Connected" while traffic goes out directly through the
    /// ISP.
    pub fn is_running(&self) -> bool {
        #[cfg(all(feature = "gui", target_os = "android"))]
        {
            if let Some(handle) = self.app_handle.lock().ok().and_then(|g| g.clone()) {
                use tauri_plugin_rustybox_vpn::RustyBoxVpnExt;
                match handle.rustybox_vpn().get_vpn_status() {
                    Ok(status) => {
                        if !status.running {
                            if let Some(err) = status.error {
                                if let Ok(mut last) = self.last_exit_error.lock() {
                                    *last = Some(err);
                                }
                            }
                        }
                        return status.running;
                    }
                    Err(_) => return false,
                }
            }
            return false;
        }

        #[cfg(not(all(feature = "gui", target_os = "android")))]
        {
            let sb_alive = {
                let mut lock = match self.process.lock() {
                    Ok(lock) => lock,
                    Err(_) => return false,
                };

                let proc = match lock.as_mut() {
                    Some(proc) => proc,
                    None => return false,
                };

                match proc.child.try_wait() {
                    Ok(None) => true,
                    Ok(Some(status)) => {
                        let output = self.recent_output_text();
                        let message = if output.is_empty() {
                            format!("sing-box core exited unexpectedly ({})", status)
                        } else {
                            format!("sing-box core exited unexpectedly ({}): {}", status, output)
                        };
                        self.log_manager.add_log("error", &message);
                        if let Ok(mut last) = self.last_exit_error.lock() {
                            *last = Some(message);
                        }
                        let _ = std::fs::remove_file(&proc.config_path);
                        *lock = None;
                        false
                    }
                    Err(_) => false,
                }
            };

            if !sb_alive {
                return false;
            }

            // If an Xray sidecar is active for this session, make sure it is still alive too.
            let xray_died = {
                if let Ok(mut xlock) = self.xray_process.lock() {
                    if let Some(xproc) = xlock.as_mut() {
                        match xproc.child.try_wait() {
                            Ok(None) => false,
                            Ok(Some(status)) => {
                                let output = self.xray_recent_output_text();
                                let message = if output.is_empty() {
                                    format!("xray sidecar exited unexpectedly ({})", status)
                                } else {
                                    format!(
                                        "xray sidecar exited unexpectedly ({}): {}",
                                        status, output
                                    )
                                };
                                self.log_manager.add_log("error", &message);
                                if let Ok(mut last) = self.last_exit_error.lock() {
                                    *last = Some(message);
                                }
                                let _ = std::fs::remove_file(&xproc.config_path);
                                *xlock = None;
                                true
                            }
                            Err(_) => true,
                        }
                    } else {
                        false
                    }
                } else {
                    false
                }
            };

            if xray_died {
                // Gracefully stop sing-box in the background so TUN/DNS are restored cleanly.
                let cm = self.clone();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = cm.stop_core().await;
                    });
                }
                return false;
            }

            true
        }
    }

    /// Takes the most recent unexpected-exit diagnostic, if any.
    pub fn take_exit_error(&self) -> Option<String> {
        self.last_exit_error
            .lock()
            .ok()
            .and_then(|mut last| last.take())
    }

    pub fn set_resource_dir(&self, dir: PathBuf) {
        let clean = normalize_path(&dir);
        if let Ok(mut lock) = self.resource_dir.lock() {
            *lock = Some(clean);
        }
    }

    pub fn set_custom_binary_path(&self, path: Option<PathBuf>) {
        if let Ok(mut lock) = self.custom_binary_path.lock() {
            *lock = path;
        }
    }

    pub fn find_binary(&self) -> Option<PathBuf> {
        // 1. Explicit custom path set by user in config
        if let Ok(lock) = self.custom_binary_path.lock() {
            if let Some(ref path) = *lock {
                if path.exists() {
                    ensure_executable(path);
                    return Some(normalize_path(path));
                } else {
                    return None;
                }
            }
        }

        let exe_name = if cfg!(target_os = "windows") {
            "sing-box.exe"
        } else {
            "sing-box"
        };

        let nixos_wrapper = PathBuf::from("/run/wrappers/bin").join(exe_name);
        if nixos_wrapper.exists() {
            return Some(nixos_wrapper);
        }

        // 2. Official Tauri resource directory (bundled with application)
        if let Ok(lock) = self.resource_dir.lock() {
            if let Some(ref res_dir) = *lock {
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
        }

        // 3. Locations relative to current executable (portable, installed deb, AppImage, macOS .app, dev)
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

                // Check grandparent paths (e.g. /usr/bin/rustybox -> /usr/lib/rustybox/bin/sing-box,
                // or RustyBox.app/Contents/MacOS/rustybox -> RustyBox.app/Contents/Resources/bin/sing-box)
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

                    // Check great-grandparent (e.g. target/debug/rustybox -> <repo>/bin/sing-box)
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

        // 6. System PATH only as last resort
        if let Ok(path) = which::which(exe_name) {
            return Some(normalize_path(&path));
        }

        None
    }

    pub fn get_version(&self) -> Result<String, CoreError> {
        if let Ok(lock) = self.cached_version.lock() {
            if let Some(ref v) = *lock {
                return Ok(v.clone());
            }
        }

        #[cfg(target_os = "android")]
        {
            return Ok("libbox (embedded)".to_string());
        }

        #[cfg(not(target_os = "android"))]
        {
            let binary = normalize_path(&self.find_binary().ok_or(CoreError::BinaryNotFound)?);
            let mut cmd = std::process::Command::new(&binary);
            if let Some(parent) = binary.parent() {
                cmd.current_dir(parent);
            }
            cmd.arg("version")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x08000000);
            }
            let output = cmd.output()?;

            if output.status.success() {
                let ver = String::from_utf8_lossy(&output.stdout);
                let result = ver.lines().next().unwrap_or("sing-box").trim().to_string();
                if let Ok(mut lock) = self.cached_version.lock() {
                    *lock = Some(result.clone());
                }
                Ok(result)
            } else {
                let err = String::from_utf8_lossy(&output.stderr);
                Err(CoreError::ValidationFailed(err.to_string()))
            }
        }
    }

    pub fn get_status(&self) -> CoreStatus {
        let is_running = self.is_running();
        let pid = if is_running {
            self.process
                .lock()
                .ok()
                .and_then(|lock| lock.as_ref().map(|p| p.pid))
        } else {
            None
        };
        let binary_path = self.find_binary().map(|p| p.display().to_string());
        let version = self.get_version().ok();

        CoreStatus {
            is_running,
            pid,
            version,
            binary_path,
        }
    }

    fn add_profile_target(
        profile: &Profile,
        tag: &str,
        outbounds: &mut Vec<serde_json::Value>,
        endpoints: &mut Vec<serde_json::Value>,
    ) {
        match &profile.protocol {
            ProtocolConfig::Vless(cfg) => {
                let mut vless_json = json!({
                    "type": "vless",
                    "tag": tag,
                    "server": profile.server,
                    "server_port": profile.port,
                    "uuid": cfg.uuid,
                    "packet_encoding": "xudp"
                });

                if let Some(ref flow) = cfg.flow {
                    if !flow.trim().is_empty() {
                        vless_json["flow"] = json!(flow.trim());
                    }
                }

                if cfg.tls {
                    let mut tls_json = json!({
                        "enabled": true
                    });
                    if let Some(ref sni) = cfg.sni {
                        tls_json["server_name"] = json!(sni);
                    }
                    if let Some(ref fp) = cfg.fingerprint {
                        tls_json["utls"] = json!({
                            "enabled": true,
                            "fingerprint": fp
                        });
                    }
                    if cfg.tls_fragment {
                        tls_json["fragment"] = json!(true);
                    }
                    if cfg.reality {
                        let mut reality_json = json!({
                            "enabled": true
                        });
                        if let Some(ref pbk) = cfg.public_key {
                            reality_json["public_key"] = json!(pbk);
                        }
                        if let Some(ref sid) = cfg.short_id {
                            reality_json["short_id"] = json!(sid);
                        }
                        tls_json["reality"] = reality_json;
                    }
                    vless_json["tls"] = tls_json;
                }

                if let Some(ref transport) = cfg.network {
                    if transport == "ws" {
                        vless_json["transport"] = json!({ "type": "ws" });
                    } else if transport == "grpc" {
                        vless_json["transport"] = json!({ "type": "grpc" });
                    }
                }

                outbounds.insert(0, vless_json);
            }
            ProtocolConfig::Shadowsocks(cfg) => {
                outbounds.insert(
                    0,
                    json!({
                        "type": "shadowsocks",
                        "tag": tag,
                        "server": profile.server,
                        "server_port": profile.port,
                        "method": cfg.method,
                        "password": cfg.password
                    }),
                );
            }
            ProtocolConfig::Openvpn(cfg) => {
                let network = if cfg.proto.to_lowercase().contains("tcp") {
                    "tcp"
                } else {
                    "udp"
                };
                let mut ovpn_json = json!({
                    "type": "openvpn-client",
                    "tag": tag,
                    "server": profile.server,
                    "server_port": profile.port,
                    "network": network,
                });

                if let Some(ref cipher) = cfg.cipher {
                    ovpn_json["data_ciphers"] = json!([cipher]);
                }

                if cfg.comp_lzo {
                    ovpn_json["allow_compression"] = json!("yes");
                    ovpn_json["compression_lzo"] = json!("yes");
                }

                let auth_val = cfg.auth.as_deref().or_else(|| {
                    if let Some(ref c) = cfg.cipher {
                        if c.to_uppercase().contains("CBC") {
                            Some("SHA1")
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                });
                if let Some(auth) = auth_val {
                    ovpn_json["auth"] = json!(auth);
                }

                if let Some(ref user) = cfg.username {
                    ovpn_json["username"] = json!(user);
                }
                if let Some(ref pass) = cfg.password {
                    ovpn_json["password"] = json!(pass);
                }

                let mut tls_json = json!({});
                let sname = cfg.server_name.as_deref().or_else(|| {
                    if profile.server.parse::<std::net::IpAddr>().is_err() {
                        Some(profile.server.as_str())
                    } else {
                        None
                    }
                });
                if let Some(sn) = sname {
                    tls_json["server_name"] = json!(sn);
                }

                if let Some(ref ca) = cfg.ca_cert {
                    let trimmed = ca.trim();
                    if !trimmed.is_empty() {
                        tls_json["certificate"] = json!([trimmed]);
                    }
                }
                if let Some(ref cert) = cfg.client_cert {
                    let trimmed = cert.trim();
                    if !trimmed.is_empty() {
                        tls_json["client_certificate"] = json!([trimmed]);
                    }
                }
                if let Some(ref key) = cfg.client_key {
                    let trimmed = key.trim();
                    if !trimmed.is_empty() {
                        tls_json["client_key"] = json!([trimmed]);
                    }
                }
                ovpn_json["tls"] = tls_json;

                if let Some(ref tls_auth) = cfg.tls_auth {
                    let trimmed = tls_auth.trim();
                    if !trimmed.is_empty() {
                        ovpn_json["static_key"] = json!([trimmed]);
                    }
                }

                endpoints.push(ovpn_json);
            }
            ProtocolConfig::Ssh(cfg) => {
                let user = if cfg.user.trim().is_empty() {
                    "root"
                } else {
                    cfg.user.trim()
                };
                let mut ssh_json = json!({
                    "type": "ssh",
                    "tag": tag,
                    "server": profile.server,
                    "server_port": profile.port,
                    "user": user
                });

                if let Some(ref pwd) = cfg.password {
                    if !pwd.is_empty() {
                        ssh_json["password"] = json!(pwd);
                    }
                }
                if let Some(ref pk) = cfg.private_key {
                    if !pk.trim().is_empty() {
                        ssh_json["private_key"] = json!(pk.trim());
                    }
                }
                if let Some(ref pk_path) = cfg.private_key_path {
                    if !pk_path.trim().is_empty() {
                        ssh_json["private_key_path"] = json!(pk_path.trim());
                    }
                }
                if let Some(ref passphrase) = cfg.private_key_passphrase {
                    if !passphrase.is_empty() {
                        ssh_json["private_key_passphrase"] = json!(passphrase);
                    }
                }
                if let Some(ref host_keys) = cfg.host_key {
                    let non_empty: Vec<&str> = host_keys
                        .iter()
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !non_empty.is_empty() {
                        ssh_json["host_key"] = json!(non_empty);
                    }
                }
                if let Some(ref cv) = cfg.client_version {
                    if !cv.trim().is_empty() {
                        ssh_json["client_version"] = json!(cv.trim());
                    }
                }

                outbounds.insert(0, ssh_json);
            }
        }
    }

    /// Returns CIDRs for the VPN server address(es), used by the TUN
    /// `route_exclude_address` option. Without this, sing-box's own outbound
    /// connection to the server is captured by its own auto_route TUN.
    fn server_exclude_cidrs(server: &str) -> Vec<String> {
        use std::net::{IpAddr, ToSocketAddrs};

        fn to_cidr(ip: IpAddr) -> String {
            match ip {
                IpAddr::V4(v4) => format!("{}/32", v4),
                IpAddr::V6(v6) => format!("{}/128", v6),
            }
        }

        if let Ok(ip) = server.parse::<IpAddr>() {
            return vec![to_cidr(ip)];
        }

        let mut result = Vec::new();
        if let Ok(addrs) = (server, 0).to_socket_addrs() {
            for addr in addrs {
                let cidr = to_cidr(addr.ip());
                if !result.contains(&cidr) {
                    result.push(cidr);
                }
            }
        }
        result
    }

    /// Validates and normalizes a user-configured IP or CIDR exclusion entry
    /// into canonical `ip/prefix` form for sing-box `route_exclude_address`.
    fn normalize_exclude_cidr(entry: &str) -> Option<String> {
        use std::net::IpAddr;

        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part.trim().parse().ok()?;
            let prefix: u8 = prefix_part.trim().parse().ok()?;
            let max_prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix <= max_prefix {
                Some(format!("{}/{}", ip, prefix))
            } else {
                None
            }
        } else {
            let ip: IpAddr = trimmed.parse().ok()?;
            match ip {
                IpAddr::V4(v4) => Some(format!("{}/32", v4)),
                IpAddr::V6(v6) => Some(format!("{}/128", v6)),
            }
        }
    }

    fn add_server_bypass(
        server: &str,
        route_rules: &mut Vec<serde_json::Value>,
        dns_rules: &mut Vec<serde_json::Value>,
    ) {
        if let Ok(ip) = server.parse::<std::net::IpAddr>() {
            let cidr = match ip {
                std::net::IpAddr::V4(_) => format!("{}/32", ip),
                std::net::IpAddr::V6(_) => format!("{}/128", ip),
            };
            route_rules.push(json!({
                "ip_cidr": [cidr],
                "outbound": "direct"
            }));
        } else {
            route_rules.push(json!({
                "domain": [server],
                "outbound": "direct"
            }));
            dns_rules.push(json!({
                "domain": [server],
                "server": "dns-direct"
            }));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn generate_singbox_config(
        &self,
        profile: &Profile,
        work_profile: Option<&Profile>,
        routing_mode: RoutingMode,
        default_action: RuleAction,
        rules: &[RoutingRule],
        remote_dns: &str,
        _direct_dns: &str,
        tun_interface_name: &str,
        tun_mtu: u32,
        log_level: &str,
        disable_ipv6: bool,
        tun_exclude_cidrs: &[String],
    ) -> serde_json::Value {
        let empty_bridges = HashMap::new();
        self.generate_singbox_config_with_xray(
            profile,
            work_profile,
            routing_mode,
            default_action,
            rules,
            remote_dns,
            _direct_dns,
            tun_interface_name,
            tun_mtu,
            log_level,
            disable_ipv6,
            tun_exclude_cidrs,
            &empty_bridges,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn generate_singbox_config_with_xray(
        &self,
        profile: &Profile,
        work_profile: Option<&Profile>,
        routing_mode: RoutingMode,
        default_action: RuleAction,
        rules: &[RoutingRule],
        remote_dns: &str,
        _direct_dns: &str,
        tun_interface_name: &str,
        tun_mtu: u32,
        log_level: &str,
        disable_ipv6: bool,
        tun_exclude_cidrs: &[String],
        xray_bridge_ports: &HashMap<&str, u16>,
    ) -> serde_json::Value {
        let mut endpoints = Vec::new();
        let mut outbounds = Vec::new();

        outbounds.push(json!({
            "type": "direct",
            "tag": "direct"
        }));

        // Add main profile as "proxy" (either directly or bridged via local Xray SOCKS5)
        if let Some(&port) = xray_bridge_ports.get("proxy") {
            outbounds.insert(
                0,
                json!({
                    "type": "socks",
                    "tag": "proxy",
                    "server": "127.0.0.1",
                    "server_port": port,
                    "version": "5",
                    "inet4_bind_address": "127.0.0.1"
                }),
            );
        } else {
            Self::add_profile_target(profile, "proxy", &mut outbounds, &mut endpoints);
        }

        // Add secondary work profile as "work" if present
        if let Some(work) = work_profile {
            if let Some(&port) = xray_bridge_ports.get("work") {
                outbounds.insert(
                    0,
                    json!({
                        "type": "socks",
                        "tag": "work",
                        "server": "127.0.0.1",
                        "server_port": port,
                        "version": "5",
                        "inet4_bind_address": "127.0.0.1"
                    }),
                );
            } else {
                Self::add_profile_target(work, "work", &mut outbounds, &mut endpoints);
            }
        }

        let mut dns_rules = Vec::new();
        let mut route_rules = Vec::new();

        route_rules.push(json!({ "action": "sniff" }));
        route_rules.push(json!({ "port": 53, "action": "hijack-dns" }));
        route_rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));

        // Bypass proxy servers themselves to prevent routing loops
        Self::add_server_bypass(&profile.server, &mut route_rules, &mut dns_rules);
        if let Some(work) = work_profile {
            Self::add_server_bypass(&work.server, &mut route_rules, &mut dns_rules);
        }

        // Configure routing for network-only / work resources if enabled
        let work_tag_opt = if work_profile.is_some() {
            Some("work")
        } else if profile.only_network_resources {
            Some("proxy")
        } else {
            None
        };

        if let Some(work_tag) = work_tag_opt {
            let hosts_entries = crate::platform::get_system_hosts_entries();
            let work_domains = hosts_entries.domains;
            let mut work_ips = hosts_entries.ip_cidrs;

            let active_work_prof = work_profile.unwrap_or(profile);
            if let ProtocolConfig::Openvpn(ref ovpn_cfg) = active_work_prof.protocol {
                if let Some(ref raw) = ovpn_cfg.raw_ovpn {
                    for route in crate::profiles::extract_ovpn_routes(raw) {
                        if !work_ips.contains(&route) {
                            work_ips.push(route);
                        }
                    }
                }
            }

            if !work_domains.is_empty() {
                route_rules.push(json!({
                    "domain": work_domains,
                    "outbound": work_tag
                }));
                dns_rules.push(json!({
                    "domain": work_domains,
                    "server": "dns-hosts"
                }));
            }
            if !work_ips.is_empty() {
                route_rules.push(json!({
                    "ip_cidr": work_ips,
                    "outbound": work_tag
                }));
            }
        }

        match routing_mode {
            RoutingMode::GlobalVpn => {}
            RoutingMode::GlobalDirect => {}
            RoutingMode::DomainRules => {
                for rule in rules {
                    if !rule.enabled {
                        continue;
                    }
                    let (rule_type, pattern, outbound) = rule.to_singbox_rule_target();
                    let dns_server = if outbound == "direct" {
                        "dns-direct"
                    } else {
                        "dns-remote"
                    };

                    dns_rules.push(json!({
                        rule_type: [pattern],
                        "server": dns_server
                    }));

                    route_rules.push(json!({
                        rule_type: [pattern],
                        "outbound": outbound
                    }));
                }
            }
        }

        // Private IP direct routing comes AFTER specific work resource rules
        // so that corporate private IPs route to the work tunnel while home/LAN stays direct.
        route_rules.push(json!({ "ip_is_private": true, "outbound": "direct" }));

        let final_outbound = if profile.only_network_resources && work_profile.is_none() {
            "direct"
        } else {
            match routing_mode {
                RoutingMode::GlobalVpn => "proxy",
                RoutingMode::GlobalDirect => "direct",
                RoutingMode::DomainRules => match default_action {
                    RuleAction::Vpn => "proxy",
                    RuleAction::Direct => "direct",
                },
            }
        };

        let final_dns = if final_outbound == "direct" {
            "dns-direct"
        } else {
            "dns-remote"
        };

        let effective_mtu = profile
            .mtu
            .unwrap_or(if tun_mtu == 0 { 1500 } else { tun_mtu });

        // Keep the VPN server itself outside the TUN. auto_route makes the TUN
        // the default route, so without these exclusions the core's own outbound
        // connection to the server would loop back into the TUN.
        let mut route_exclude_address = Vec::new();
        let mut servers = vec![profile.server.as_str()];
        if let Some(work) = work_profile {
            servers.push(work.server.as_str());
        }
        for server in servers {
            let cidrs = Self::server_exclude_cidrs(server);
            if cidrs.is_empty() {
                self.log_manager.add_log(
                    "warn",
                    &format!(
                        "Could not resolve VPN server '{}' for TUN route exclusion",
                        server
                    ),
                );
            }
            for cidr in cidrs {
                if !route_exclude_address.contains(&cidr) {
                    route_exclude_address.push(cidr);
                }
            }
        }

        for entry in tun_exclude_cidrs {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(cidr) = Self::normalize_exclude_cidr(trimmed) {
                if !route_exclude_address.contains(&cidr) {
                    route_exclude_address.push(cidr);
                }
            } else {
                self.log_manager.add_log(
                    "warn",
                    &format!("Ignoring invalid TUN exclude address '{}'", trimmed),
                );
            }
        }

        let mut tun_inbound = self.tun_manager.generate_tun_inbound(
            tun_interface_name,
            effective_mtu,
            &route_exclude_address,
        );
        let is_ssh = matches!(profile.protocol, ProtocolConfig::Ssh(_));
        if is_ssh {
            tun_inbound["strict_route"] = json!(false);
        }
        if disable_ipv6 || is_ssh {
            // Omit IPv6 TUN address when IPv6 is disabled (or for SSH servers lacking IPv6).
            tun_inbound["address"] = json!(["172.19.0.1/30"]);
        }

        let remote_dns_val = if remote_dns.is_empty() {
            "1.1.1.1"
        } else {
            remote_dns
        };

        let direct_dns_val = if _direct_dns.is_empty() || _direct_dns == "local" {
            "77.88.8.8"
        } else {
            _direct_dns
        };

        let hosts_path = crate::platform::hosts::get_system_hosts_path();
        let hosts_server = json!({
            "tag": "dns-hosts",
            "type": "hosts",
            "path": [hosts_path.to_string_lossy()]
        });

        // SSH outbound only supports TCP (direct-tcpip); UDP DNS queries through it would fail.
        let remote_dns_type = if matches!(profile.protocol, ProtocolConfig::Ssh(_)) {
            "tcp"
        } else {
            "udp"
        };

        // sing-box emits "sing-box started" at info level; clamp less-verbose
        // levels ("warn", "error", "fatal", "panic") to "info" so startup readiness
        // detection never times out.
        let effective_log_level = match log_level.trim().to_ascii_lowercase().as_str() {
            "trace" => "trace",
            "debug" => "debug",
            _ => "info",
        };

        let mut final_config = json!({
            "log": {
                "level": effective_log_level,
                "timestamp": true
            },
            "dns": {
                "servers": [
                    {
                        "tag": "dns-remote",
                        "type": remote_dns_type,
                        "server": remote_dns_val,
                        "detour": "proxy"
                    },
                    {
                        "tag": "dns-direct",
                        "type": "udp",
                        "server": direct_dns_val
                    },
                    hosts_server
                ],
                "rules": dns_rules,
                "final": final_dns
            },
            "inbounds": [tun_inbound],
            "outbounds": outbounds,
            "route": {
                "auto_detect_interface": true,
                "default_domain_resolver": "dns-direct",
                "rules": route_rules,
                "final": final_outbound
            }
        });

        if disable_ipv6 || is_ssh {
            final_config["dns"]["strategy"] = json!("ipv4_only");
        }

        if !endpoints.is_empty() {
            final_config["endpoints"] = json!(endpoints);
        }

        final_config
    }

    pub fn validate_config(&self, config: &serde_json::Value) -> Result<(), CoreError> {
        let binary = normalize_path(&self.find_binary().ok_or(CoreError::BinaryNotFound)?);
        let version = self.get_version()?;
        validate_singbox_version(&version, &binary)?;

        let temp_dir = std::env::temp_dir();
        let temp_config = temp_dir.join(format!("rustybox_check_{}.json", uuid::Uuid::new_v4()));

        let json_str = serde_json::to_string_pretty(config)?;
        std::fs::write(&temp_config, json_str)?;

        let mut cmd = std::process::Command::new(&binary);
        if let Some(parent) = binary.parent() {
            cmd.current_dir(parent);
        }
        cmd.arg("check")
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
                    let err = String::from_utf8_lossy(&out.stderr);
                    Err(CoreError::ValidationFailed(err.to_string()))
                }
            }
            Err(e) => Err(CoreError::Io(e)),
        }
    }

    pub async fn start_core(&self, config: serde_json::Value) -> Result<u32, CoreError> {
        self.start_core_with_xray(config, None, Vec::new()).await
    }

    pub async fn start_core_with_xray(
        &self,
        config: serde_json::Value,
        xray_config: Option<serde_json::Value>,
        xray_ports: Vec<u16>,
    ) -> Result<u32, CoreError> {
        #[cfg(all(feature = "gui", target_os = "android"))]
        {
            let _ = xray_ports;
            return self.start_core_android(&config, xray_config.as_ref()).await;
        }

        #[cfg(not(all(feature = "gui", target_os = "android")))]
        {
            if let Some(ref xcfg) = xray_config {
                self.start_xray_sidecar(xcfg, &xray_ports).await?;
            }

            let res = match self.start_core_attempt(&config).await {
                Ok(pid) => Ok(pid),
                Err(CoreError::StartFailed(ref msg))
                    if msg.contains("Cannot create a file when that file already exists")
                        || msg.contains("open existing adapter: Element not found")
                        || msg.contains("configure tun interface") =>
                {
                    self.log_manager.add_log(
                        "warn",
                        "Detected TUN adapter collision from previous session; performing deep cleanup and retrying...",
                    );
                    #[cfg(any(target_os = "windows", target_os = "linux"))]
                    {
                        let tun_name = config["inbounds"]
                            .as_array()
                            .and_then(|arr| arr.first())
                            .and_then(|inb| inb["interface_name"].as_str())
                            .unwrap_or("rustybox-tun");
                        self.tun_manager.cleanup_stale_adapter(tun_name);
                        tokio::time::sleep(Duration::from_millis(1000)).await;
                    }
                    self.start_core_attempt(&config).await
                }
                Err(e) => Err(e),
            };

            if res.is_err() && xray_config.is_some() {
                self.stop_xray_sidecar().await;
            }
            res
        }
    }

    #[cfg(not(all(feature = "gui", target_os = "android")))]
    async fn start_xray_sidecar(
        &self,
        xray_config: &serde_json::Value,
        ports: &[u16],
    ) -> Result<u32, CoreError> {
        self.stop_xray_sidecar().await;

        let res_dir = self.resource_dir.lock().ok().and_then(|g| g.clone());
        let sb_path = self.find_binary();
        let xray_binary = xray::find_xray_binary(res_dir.as_deref(), sb_path.as_deref())
            .ok_or_else(|| {
                CoreError::StartFailed(
                    "xray binary not found (required for VLESS Encryption / finalmask profiles). Please run scripts/download-xray or reinstall RustyBox.".to_string(),
                )
            })?;

        xray::validate_xray_config(&xray_binary, xray_config)?;

        let temp_dir = std::env::temp_dir();
        let config_path = temp_dir.join(format!("rustybox_xray_{}.json", uuid::Uuid::new_v4()));
        let json_str = serde_json::to_string_pretty(xray_config)?;
        crate::secrets::write_secure_file(&config_path, json_str.as_bytes())?;

        if let Ok(mut recent) = self.xray_recent_output.lock() {
            recent.clear();
        }

        self.log_manager.add_log(
            "info",
            &format!(
                "Starting xray sidecar with binary {}",
                xray_binary.display()
            ),
        );

        let mut cmd = Command::new(&xray_binary);
        if let Some(parent) = xray_binary.parent() {
            cmd.current_dir(parent);
        }
        cmd.arg("run")
            .arg("-c")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(target_os = "windows")]
        {
            cmd.creation_flags(0x08000000 | 0x00000200);
        }

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                let _ = std::fs::remove_file(&config_path);
                return Err(CoreError::Io(e));
            }
        };
        let pid = child.id().unwrap_or(0);

        if let Some(stdout) = child.stdout.take() {
            let log_mgr = self.log_manager.clone();
            let recent = self.xray_recent_output.clone();
            let health = self.upstream_health.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    record_xray_health_line(&health, &line);
                    if let Ok(mut recent) = recent.lock() {
                        if recent.len() >= 40 {
                            recent.pop_front();
                        }
                        recent.push_back(line.clone());
                    }
                    let level = detect_level(&line);
                    log_mgr.add_log(level, &format!("[xray] {}", line));
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let log_mgr = self.log_manager.clone();
            let recent = self.xray_recent_output.clone();
            let health = self.upstream_health.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    record_xray_health_line(&health, &line);
                    if let Ok(mut recent) = recent.lock() {
                        if recent.len() >= 40 {
                            recent.pop_front();
                        }
                        recent.push_back(line.clone());
                    }
                    let level = detect_level(&line);
                    log_mgr.add_log(level, &format!("[xray] {}", line));
                }
            });
        }

        {
            let mut lock = self
                .xray_process
                .lock()
                .map_err(|e| CoreError::Lock(e.to_string()))?;
            *lock = Some(XrayProcess {
                child,
                pid,
                config_path: config_path.clone(),
            });
        }

        // Wait up to 5s for Xray's loopback SOCKS5 listener(s) to accept connections.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let exited_status = {
                let mut lock = self
                    .xray_process
                    .lock()
                    .map_err(|e| CoreError::Lock(e.to_string()))?;
                match lock.as_mut() {
                    Some(proc) => match proc.child.try_wait() {
                        Ok(Some(status)) => Some(status),
                        Ok(None) => None,
                        Err(_) => None,
                    },
                    None => None,
                }
            };

            if let Some(status) = exited_status {
                if let Ok(mut lock) = self.xray_process.lock() {
                    *lock = None;
                }
                let _ = std::fs::remove_file(&config_path);
                let details = self.xray_recent_output_text();
                let msg = if details.is_empty() {
                    format!("xray sidecar exited during startup ({})", status)
                } else {
                    format!(
                        "xray sidecar exited during startup ({}): {}",
                        status, details
                    )
                };
                self.log_manager.add_log("error", &msg);
                return Err(CoreError::StartFailed(msg));
            }

            let mut all_ready = true;
            for &port in ports {
                if tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .is_err()
                {
                    all_ready = false;
                    break;
                }
            }
            if all_ready {
                break;
            }

            if Instant::now() >= deadline {
                self.stop_xray_sidecar().await;
                let details = self.xray_recent_output_text();
                let msg = if details.is_empty() {
                    "xray sidecar startup timed out waiting for SOCKS5 bridge".to_string()
                } else {
                    format!("xray sidecar startup timed out: {}", details)
                };
                self.log_manager.add_log("error", &msg);
                return Err(CoreError::StartFailed(msg));
            }

            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        self.log_manager.add_log(
            "info",
            &format!("xray sidecar started successfully (PID: {})", pid),
        );
        Ok(pid)
    }

    #[cfg(not(all(feature = "gui", target_os = "android")))]
    async fn stop_xray_sidecar(&self) {
        let xproc_opt = {
            if let Ok(mut lock) = self.xray_process.lock() {
                lock.take()
            } else {
                None
            }
        };

        if let Some(mut xproc) = xproc_opt {
            self.log_manager
                .add_log("info", "Stopping xray sidecar process...");
            graceful_terminate_child(&mut xproc.child, xproc.pid, 3000).await;
            let _ = std::fs::remove_file(&xproc.config_path);
            self.log_manager.add_log("info", "xray sidecar stopped");
        }
    }

    #[cfg(all(feature = "gui", target_os = "android"))]
    async fn start_core_android(
        &self,
        config: &serde_json::Value,
        xray_config: Option<&serde_json::Value>,
    ) -> Result<u32, CoreError> {
        let handle = self
            .app_handle
            .lock()
            .map_err(|e| CoreError::Lock(e.to_string()))?
            .clone()
            .ok_or_else(|| {
                CoreError::StartFailed("Android AppHandle is not initialized".to_string())
            })?;

        if let Ok(mut last) = self.last_exit_error.lock() {
            *last = None;
        }

        let json_str = serde_json::to_string_pretty(config)?;
        let xray_json = match xray_config {
            Some(xcfg) => Some(serde_json::to_string_pretty(xcfg)?),
            None => None,
        };
        self.log_manager.add_log(
            "info",
            if xray_json.is_some() {
                "Starting Android VPN service via libbox + xray sidecar..."
            } else {
                "Starting Android VPN service via libbox..."
            },
        );

        let h = handle.clone();
        tokio::task::spawn_blocking(move || {
            use tauri_plugin_rustybox_vpn::RustyBoxVpnExt;
            h.rustybox_vpn().start_vpn(json_str, xray_json)
        })
        .await
        .map_err(|e| CoreError::StartFailed(format!("Task join error: {}", e)))?
        .map_err(CoreError::StartFailed)?;

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let h_status = handle.clone();
            let status = tokio::task::spawn_blocking(move || {
                use tauri_plugin_rustybox_vpn::RustyBoxVpnExt;
                h_status.rustybox_vpn().get_vpn_status()
            })
            .await
            .map_err(|e| CoreError::StartFailed(format!("Task join error: {}", e)))?
            .map_err(CoreError::StartFailed)?;

            if status.running {
                self.log_manager
                    .add_log("info", "Android VPN service (libbox) started");
                return Ok(1);
            }
            if let Some(err) = status.error {
                self.log_manager
                    .add_log("error", &format!("Android VPN service error: {}", err));
                return Err(CoreError::StartFailed(err));
            }
            if Instant::now() >= deadline {
                let msg = "Timed out waiting for Android VPN service to start".to_string();
                self.log_manager.add_log("error", &msg);
                return Err(CoreError::StartFailed(msg));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn start_core_attempt(&self, config: &serde_json::Value) -> Result<u32, CoreError> {
        {
            let lock = self
                .process
                .lock()
                .map_err(|e| CoreError::Lock(e.to_string()))?;
            if lock.is_some() {
                return Err(CoreError::AlreadyRunning);
            }
        }

        let binary = normalize_path(&self.find_binary().ok_or(CoreError::BinaryNotFound)?);
        self.validate_config(config)?;

        let temp_dir = std::env::temp_dir();
        let config_path = temp_dir.join(format!("rustybox_run_{}.json", uuid::Uuid::new_v4()));
        let json_str = serde_json::to_string_pretty(config)?;
        crate::secrets::write_secure_file(&config_path, json_str.as_bytes())?;

        if let Ok(mut recent) = self.recent_output.lock() {
            recent.clear();
        }
        if let Ok(mut last) = self.last_exit_error.lock() {
            *last = None;
        }
        self.reset_upstream_health();

        let tun_interface_name = config["inbounds"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|inb| inb["interface_name"].as_str())
            .unwrap_or("rustybox-tun")
            .to_string();

        self.log_manager.add_log(
            "info",
            &format!("Starting sing-box core with binary {}", binary.display()),
        );

        // Pre-flight cleanup: remove any orphaned or conflicting TUN adapter left over from crashes
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        {
            self.tun_manager.cleanup_stale_adapter(&tun_interface_name);
        }

        let mut cmd = Command::new(&binary);
        if let Some(parent) = binary.parent() {
            cmd.current_dir(parent);
        }
        cmd.arg("run")
            .arg("-c")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(target_os = "windows")]
        {
            // CREATE_NO_WINDOW (0x08000000) prevents console window popup
            // CREATE_NEW_PROCESS_GROUP (0x00000200) allows sending CTRL_BREAK for graceful shutdown
            cmd.creation_flags(0x08000000 | 0x00000200);
        }

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => {
                let _ = std::fs::remove_file(&config_path);
                return Err(CoreError::Io(e));
            }
        };
        let pid = child.id().unwrap_or(0);
        let started_flag = Arc::new(AtomicBool::new(false));

        if let Some(stdout) = child.stdout.take() {
            let log_mgr = self.log_manager.clone();
            let recent = self.recent_output.clone();
            let started = started_flag.clone();
            let health = self.upstream_health.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    if line.contains("sing-box started") {
                        started.store(true, Ordering::SeqCst);
                    }
                    record_upstream_health_line(&health, &line);
                    if let Ok(mut recent) = recent.lock() {
                        if recent.len() >= 40 {
                            recent.pop_front();
                        }
                        recent.push_back(line.clone());
                    }
                    let level = detect_level(&line);
                    log_mgr.add_log(level, &line);
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let log_mgr = self.log_manager.clone();
            let recent = self.recent_output.clone();
            let started = started_flag.clone();
            let health = self.upstream_health.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    // sing-box reports readiness on stderr as well.
                    if line.contains("sing-box started") {
                        started.store(true, Ordering::SeqCst);
                    }
                    record_upstream_health_line(&health, &line);
                    if let Ok(mut recent) = recent.lock() {
                        if recent.len() >= 40 {
                            recent.pop_front();
                        }
                        recent.push_back(line.clone());
                    }
                    let level = detect_level(&line);
                    log_mgr.add_log(level, &line);
                }
            });
        }

        {
            let mut lock = self
                .process
                .lock()
                .map_err(|e| CoreError::Lock(e.to_string()))?;
            *lock = Some(CoreProcess {
                child,
                pid,
                config_path: config_path.clone(),
                tun_interface_name,
            });
        }

        // sing-box creates the TUN interface and installs routes before it logs
        // "sing-box started". Wait for that marker (or an early exit) so the UI
        // never reports "Connected" while the core is dead and traffic silently
        // bypasses the tunnel.
        // Wintun driver setup timeout is 15 seconds; give it up to 18s before declaring timeout.
        let deadline = Instant::now() + Duration::from_secs(18);
        let mut startup_timed_out = false;
        loop {
            let exit_status = {
                let mut lock = self
                    .process
                    .lock()
                    .map_err(|e| CoreError::Lock(e.to_string()))?;
                match lock.as_mut() {
                    Some(proc) => proc
                        .child
                        .try_wait()
                        .map_err(CoreError::Io)?
                        .map(|status| status.to_string()),
                    // Stopped externally (e.g. user pressed disconnect).
                    None => Some("stopped".to_string()),
                }
            };

            if let Some(status) = exit_status {
                // Give the stdout/stderr readers a moment to drain the pipe so
                // the diagnostic contains sing-box's own error message.
                tokio::time::sleep(Duration::from_millis(200)).await;
                if let Ok(mut lock) = self.process.lock() {
                    *lock = None;
                }
                let _ = std::fs::remove_file(&config_path);
                let details = self.recent_output_text();
                let message = if details.is_empty() {
                    format!("sing-box exited during startup ({})", status)
                } else if details.contains("Access is denied") {
                    format!(
                        "sing-box exited during startup ({}): {}. Administrator privileges are required to configure the TUN interface on Windows. Please run RustyBox as Administrator.",
                        status, details
                    )
                } else if details.to_lowercase().contains("operation not permitted") {
                    format!(
                        "sing-box exited during startup ({}): {}. Administrator (root) privileges are required to configure the TUN interface. Use 'Restart as Administrator' or run RustyBox with elevated privileges.",
                        status, details
                    )
                } else {
                    format!("sing-box exited during startup ({}): {}", status, details)
                };
                self.log_manager.add_log("error", &message);
                return Err(CoreError::StartFailed(message));
            }

            if started_flag.load(Ordering::SeqCst) {
                break;
            }

            if Instant::now() >= deadline {
                startup_timed_out = true;
                break;
            }

            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        if startup_timed_out || !self.is_running() {
            let proc_opt = {
                let mut lock = self
                    .process
                    .lock()
                    .map_err(|e| CoreError::Lock(e.to_string()))?;
                lock.take()
            };
            if let Some(mut proc) = proc_opt {
                let _ = proc.child.kill().await;
            }
            let _ = std::fs::remove_file(&config_path);
            let details = self.recent_output_text();
            let message = if details.is_empty() {
                "sing-box startup timed out waiting for TUN readiness".to_string()
            } else {
                format!("sing-box startup timed out: {}", details)
            };
            self.log_manager.add_log("error", &message);
            return Err(CoreError::StartFailed(message));
        }

        self.log_manager.add_log(
            "info",
            &format!("sing-box core started successfully (PID: {})", pid),
        );

        Ok(pid)
    }

    pub async fn stop_core(&self) -> Result<(), CoreError> {
        #[cfg(all(feature = "gui", target_os = "android"))]
        {
            let handle = self
                .app_handle
                .lock()
                .map_err(|e| CoreError::Lock(e.to_string()))?
                .clone()
                .ok_or(CoreError::NotRunning)?;

            self.log_manager
                .add_log("info", "Stopping Android VPN service...");

            let h = handle.clone();
            tokio::task::spawn_blocking(move || {
                use tauri_plugin_rustybox_vpn::RustyBoxVpnExt;
                h.rustybox_vpn().stop_vpn()
            })
            .await
            .map_err(|e| CoreError::StartFailed(format!("Task join error: {}", e)))?
            .map_err(CoreError::StartFailed)?;

            for _ in 0..20 {
                let h_status = handle.clone();
                if let Ok(Ok(st)) = tokio::task::spawn_blocking(move || {
                    use tauri_plugin_rustybox_vpn::RustyBoxVpnExt;
                    h_status.rustybox_vpn().get_vpn_status()
                })
                .await
                {
                    if !st.running {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            self.log_manager
                .add_log("info", "Android VPN service stopped");
            return Ok(());
        }

        #[cfg(not(all(feature = "gui", target_os = "android")))]
        {
            let mut proc_opt = {
                let mut lock = self
                    .process
                    .lock()
                    .map_err(|e| CoreError::Lock(e.to_string()))?;
                lock.take()
            };

            if let Some(mut proc) = proc_opt.take() {
                self.log_manager
                    .add_log("info", "Stopping sing-box core process...");

                graceful_terminate_child(&mut proc.child, proc.pid, 5000).await;

                let _ = std::fs::remove_file(&proc.config_path);
                self.reset_upstream_health();

                // Clean up any residual adapter (and Linux per-link DNS/routes if SIGKILL was needed)
                #[cfg(any(target_os = "windows", target_os = "linux"))]
                {
                    self.tun_manager
                        .cleanup_stale_adapter(&proc.tun_interface_name);
                }

                self.stop_xray_sidecar().await;

                self.log_manager
                    .add_log("info", "sing-box core process stopped");
                Ok(())
            } else {
                let had_xray = self
                    .xray_process
                    .lock()
                    .map(|g| g.is_some())
                    .unwrap_or(false);
                if had_xray {
                    self.stop_xray_sidecar().await;
                    Ok(())
                } else {
                    Err(CoreError::NotRunning)
                }
            }
        }
    }
}

#[cfg(not(all(feature = "gui", target_os = "android")))]
async fn graceful_terminate_child(child: &mut Child, pid: u32, timeout_ms: u64) {
    #[cfg(target_os = "windows")]
    {
        extern "system" {
            fn AttachConsole(dwProcessId: u32) -> i32;
            fn FreeConsole() -> i32;
            fn GenerateConsoleCtrlEvent(dwCtrlEvent: u32, dwProcessGroupId: u32) -> i32;
            fn SetConsoleCtrlHandler(
                handlerRoutine: Option<extern "system" fn(u32) -> i32>,
                add: i32,
            ) -> i32;
            fn GetStdHandle(nStdHandle: u32) -> isize;
            fn SetStdHandle(nStdHandle: u32, hHandle: isize) -> i32;
        }
        extern "system" fn ignore_console_ctrl(_: u32) -> i32 {
            1 // TRUE: event handled, prevents Windows from terminating the parent process
        }
        const CTRL_BREAK_EVENT: u32 = 1;
        const STD_INPUT_HANDLE: u32 = 0xFFFFFFF6;
        const STD_OUTPUT_HANDLE: u32 = 0xFFFFFFF5;
        const STD_ERROR_HANDLE: u32 = 0xFFFFFFF4;

        unsafe {
            let h_in = GetStdHandle(STD_INPUT_HANDLE);
            let h_out = GetStdHandle(STD_OUTPUT_HANDLE);
            let h_err = GetStdHandle(STD_ERROR_HANDLE);

            if AttachConsole(pid) != 0 {
                SetConsoleCtrlHandler(Some(ignore_console_ctrl), 1);
                GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid);
                FreeConsole();
                SetConsoleCtrlHandler(Some(ignore_console_ctrl), 0);

                SetStdHandle(STD_INPUT_HANDLE, h_in);
                SetStdHandle(STD_OUTPUT_HANDLE, h_out);
                SetStdHandle(STD_ERROR_HANDLE, h_err);
            } else {
                GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid);
            }
        }
        let graceful_exit =
            tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await;
        if graceful_exit.is_err() {
            let _ = child.kill().await;
        }
    }

    #[cfg(unix)]
    {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const SIGTERM: i32 = 15;
        if pid > 0 {
            unsafe {
                kill(pid as i32, SIGTERM);
            }
        }
        let graceful_exit =
            tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await;
        if graceful_exit.is_err() {
            let _ = child.kill().await;
        }
    }

    #[cfg(not(any(target_os = "windows", unix)))]
    {
        let _ = (pid, timeout_ms);
        let _ = child.kill().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::{ShadowsocksConfig, VlessConfig};

    #[test]
    fn test_generate_vless_singbox_config() {
        let log_mgr = LogManager::default();
        let core_mgr = CoreManager::new(log_mgr);

        let vless_cfg = VlessConfig {
            uuid: "b831381d-6324-4d53-ad4f-8cda98b3f811".to_string(),
            flow: Some("xtls-rprx-vision".to_string()),
            network: Some("tcp".to_string()),
            tls: true,
            sni: Some("example.com".to_string()),
            fingerprint: Some("chrome".to_string()),
            reality: true,
            public_key: Some("enlGdIoYJfgX5TRxi5iQnDDFG-6TVwrPLtj00OdXvlM".to_string()),
            short_id: Some("1234".to_string()),
            tls_fragment: false,
            ..Default::default()
        };
        let profile = Profile::new_vless(
            "Test Reality".to_string(),
            "1.2.3.4".to_string(),
            443,
            vless_cfg,
        );

        let rule1 = RoutingRule::new("direct.example.org", RuleAction::Direct);
        let rule2 = RoutingRule::new("*.vpn.example.org", RuleAction::Vpn);

        let config = core_mgr.generate_singbox_config(
            &profile,
            None,
            RoutingMode::DomainRules,
            RuleAction::Vpn,
            &[rule1, rule2],
            "1.1.1.1",
            "local",
            "rustybox-tun",
            1500,
            "info",
            false,
            &[],
        );

        assert_eq!(config["dns"]["servers"][0]["tag"], "dns-remote");
        assert_eq!(config["inbounds"][0]["mtu"], 1500);
        assert_eq!(
            config["inbounds"][0]["route_exclude_address"],
            serde_json::json!(["1.2.3.4/32"])
        );
        assert_eq!(config["outbounds"][0]["type"], "vless");
        assert_eq!(
            config["outbounds"][0]["uuid"],
            "b831381d-6324-4d53-ad4f-8cda98b3f811"
        );
        assert_eq!(config["route"]["final"], "proxy");
        assert_eq!(config["route"]["rules"][0]["action"], "sniff");
        assert_eq!(config["route"]["rules"][1]["action"], "hijack-dns");

        if core_mgr.find_binary().is_some() {
            let val_res = core_mgr.validate_config(&config);
            assert!(val_res.is_ok(), "Validation failed: {:?}", val_res.err());
        }
    }

    #[test]
    fn test_is_not_running_without_process() {
        let core_mgr = CoreManager::new(LogManager::default());
        assert!(!core_mgr.is_running());
        assert!(core_mgr.take_exit_error().is_none());
        assert!(!core_mgr.get_status().is_running);
    }

    #[test]
    fn test_generate_shadowsocks_singbox_config() {
        let log_mgr = LogManager::default();
        let core_mgr = CoreManager::new(log_mgr);

        let ss_cfg = ShadowsocksConfig {
            method: "chacha20-ietf-poly1305".to_string(),
            password: "mypassword123".to_string(),
            has_password: false,
        };
        let profile =
            Profile::new_shadowsocks("Test SS".to_string(), "9.9.9.9".to_string(), 8388, ss_cfg);

        let config = core_mgr.generate_singbox_config(
            &profile,
            None,
            RoutingMode::GlobalVpn,
            RuleAction::Vpn,
            &[],
            "8.8.8.8",
            "local",
            "rustybox-tun",
            1500,
            "info",
            false,
            &[],
        );

        assert_eq!(config["inbounds"][0]["mtu"], 1500);
        assert_eq!(config["outbounds"][0]["type"], "shadowsocks");
        assert_eq!(config["outbounds"][0]["method"], "chacha20-ietf-poly1305");
        assert_eq!(config["outbounds"][0]["password"], "mypassword123");

        if core_mgr.find_binary().is_some() {
            let val_res = core_mgr.validate_config(&config);
            assert!(val_res.is_ok(), "Validation failed: {:?}", val_res.err());
        }
    }

    #[test]
    fn test_strip_ansi_and_diagnostic_formatting() {
        let raw = "+0300 2026-10-21 15:12:06 \x1b[36mINFO\x1b[0m network: updated\n\x1b[31mFATAL\x1b[0m[0015] start service: configure tun interface: (create adapter: Cannot create a file when that file already exists.)";
        let stripped = strip_ansi(raw);
        assert!(!stripped.contains("\x1b"));
        assert!(stripped.contains("INFO network: updated"));
        assert!(stripped.contains("FATAL[0015] start service: configure tun interface"));

        let lines = vec![
            "\x1b[36mINFO\x1b[0m normal log".to_string(),
            "\x1b[31mFATAL\x1b[0m[0015] start service: create adapter error".to_string(),
        ];
        let formatted = format_diagnostic_lines(&lines);
        assert_eq!(formatted, "FATAL[0015] start service: create adapter error");
    }

    #[test]
    fn test_custom_binary_path() {
        let core_mgr = CoreManager::new(LogManager::default());
        let temp = tempfile::NamedTempFile::new().unwrap();
        let path = temp.path().to_path_buf();
        core_mgr.set_custom_binary_path(Some(path.clone()));
        assert_eq!(core_mgr.find_binary(), Some(path));

        core_mgr.set_custom_binary_path(Some(PathBuf::from("/nonexistent/sing-box")));
        assert_eq!(core_mgr.find_binary(), None);
    }

    #[test]
    fn test_parse_version_tuple() {
        assert_eq!(
            parse_version_tuple("sing-box version 1.14.3"),
            Some((1, 14, 3))
        );
        assert_eq!(
            parse_version_tuple("sing-box version 1.11.0"),
            Some((1, 11, 0))
        );
        assert_eq!(
            parse_version_tuple("sing-box version 1.15.0-alpha.12"),
            Some((1, 15, 0))
        );
        assert_eq!(parse_version_tuple("v1.14.0"), Some((1, 14, 0)));
        assert_eq!(parse_version_tuple("invalid"), None);
    }

    #[test]
    fn test_validate_singbox_version() {
        let dummy_path = PathBuf::from("/bin/sing-box");
        assert!(validate_singbox_version("sing-box version 1.14.3", &dummy_path).is_ok());
        assert!(validate_singbox_version("sing-box version 1.14.0", &dummy_path).is_ok());
        assert!(validate_singbox_version("sing-box version 1.15.0", &dummy_path).is_ok());

        let res = validate_singbox_version("sing-box version 1.11.0", &dummy_path);
        assert!(res.is_err());
        let err_msg = res.unwrap_err().to_string();
        assert!(err_msg.contains("Incompatible sing-box version detected"));
        assert!(err_msg.contains("1.11.0"));
    }

    #[test]
    fn test_resource_dir_priority() {
        let core_mgr = CoreManager::new(LogManager::default());
        let temp_dir = tempfile::tempdir().unwrap();
        let exe_name = if cfg!(target_os = "windows") {
            "sing-box.exe"
        } else {
            "sing-box"
        };
        let dummy_bin = temp_dir.path().join("bin").join(exe_name);
        std::fs::create_dir_all(dummy_bin.parent().unwrap()).unwrap();
        std::fs::write(&dummy_bin, "fake-binary").unwrap();

        core_mgr.set_resource_dir(temp_dir.path().to_path_buf());
        assert_eq!(core_mgr.find_binary(), Some(dummy_bin));
    }

    #[test]
    fn test_normalize_path() {
        #[cfg(target_os = "windows")]
        {
            assert_eq!(
                normalize_path(std::path::Path::new(r"\\?\C:\Users\app\sing-box.exe")),
                PathBuf::from(r"C:\Users\app\sing-box.exe")
            );
            assert_eq!(
                normalize_path(std::path::Path::new(r"\\?\UNC\server\share\sing-box.exe")),
                PathBuf::from(r"\\server\share\sing-box.exe")
            );
            assert_eq!(
                normalize_path(std::path::Path::new(r"C:\Users\app\sing-box.exe")),
                PathBuf::from(r"C:\Users\app\sing-box.exe")
            );
        }
        #[cfg(not(target_os = "windows"))]
        {
            assert_eq!(
                normalize_path(std::path::Path::new("/usr/bin/sing-box")),
                PathBuf::from("/usr/bin/sing-box")
            );
        }
    }

    #[test]
    fn test_generate_openvpn_singbox_config() {
        use crate::profiles::OpenvpnConfig;
        let core_mgr = CoreManager::new(LogManager::default());
        let profile = Profile::new_openvpn(
            "TestOVPN".to_string(),
            "195.122.253.130".to_string(),
            12345,
            OpenvpnConfig {
                proto: "udp".to_string(),
                username: Some("user1".to_string()),
                password: Some("secret".to_string()),
                ca_cert: Some(
                    "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----".to_string(),
                ),
                client_cert: Some(
                    "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----".to_string(),
                ),
                client_key: Some(
                    "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----".to_string(),
                ),
                cipher: Some("AES-256-CBC".to_string()),
                comp_lzo: true,
                tls_auth: None,
                tls_crypt: None,
                auth_user_pass_required: true,
                raw_ovpn: None,
                auth: None,
                server_name: None,
                has_password: false,
                has_client_key: false,
            },
        );

        let cfg = core_mgr.generate_singbox_config(
            &profile,
            None,
            RoutingMode::GlobalVpn,
            RuleAction::Vpn,
            &[],
            "1.1.1.1",
            "77.88.8.8",
            "rustybox-tun",
            1500,
            "info",
            false,
            &[],
        );

        assert_eq!(cfg["inbounds"][0]["mtu"], 1500);

        let endpoints = cfg["endpoints"].as_array().expect("Should have endpoints");
        assert_eq!(endpoints.len(), 1);
        let ep = &endpoints[0];
        assert_eq!(ep["type"], "openvpn-client");
        assert_eq!(ep["tag"], "proxy");
        assert_eq!(ep["server"], "195.122.253.130");
        assert_eq!(ep["server_port"], 12345);
        assert_eq!(ep["network"], "udp");
        assert_eq!(ep["allow_compression"], "yes");
        assert_eq!(ep["compression_lzo"], "yes");
        assert_eq!(ep["auth"], "SHA1");
        assert_eq!(ep["username"], "user1");
        assert_eq!(ep["password"], "secret");
        assert_eq!(ep["data_ciphers"][0], "AES-256-CBC");
        assert!(ep["tls"].get("server_name").is_none());
        assert!(ep["tls"]["certificate"][0].as_str().unwrap().contains("CA"));
        assert!(ep["tls"]["client_certificate"][0]
            .as_str()
            .unwrap()
            .contains("CERT"));
        assert!(ep["tls"]["client_key"][0].as_str().unwrap().contains("KEY"));

        let outbounds = cfg["outbounds"].as_array().expect("Should have outbounds");
        assert_eq!(outbounds.len(), 1);
        assert_eq!(outbounds[0]["tag"], "direct");
    }

    #[test]
    fn test_generate_dual_vpn_singbox_config() {
        let log_mgr = LogManager::default();
        let core_mgr = CoreManager::new(log_mgr);

        let vless_cfg = VlessConfig {
            uuid: "b831381d-6324-4d53-ad4f-8cda98b3f811".to_string(),
            flow: Some("xtls-rprx-vision".to_string()),
            network: Some("tcp".to_string()),
            tls: true,
            sni: Some("main-vpn.com".to_string()),
            fingerprint: Some("chrome".to_string()),
            reality: false,
            public_key: None,
            short_id: None,
            tls_fragment: false,
            ..Default::default()
        };
        let main_profile = Profile::new_vless(
            "Main VLESS".to_string(),
            "1.2.3.4".to_string(),
            443,
            vless_cfg,
        );

        let work_profile = Profile::new_openvpn(
            "Work OpenVPN".to_string(),
            "195.122.253.130".to_string(),
            12345,
            crate::profiles::OpenvpnConfig {
                proto: "udp".to_string(),
                username: Some("workuser".to_string()),
                password: Some("secret".to_string()),
                ca_cert: Some(
                    "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----".to_string(),
                ),
                client_cert: None,
                client_key: None,
                cipher: Some("AES-256-CBC".to_string()),
                comp_lzo: true,
                tls_auth: None,
                tls_crypt: None,
                auth_user_pass_required: true,
                raw_ovpn: Some("iroute 192.168.100.0 255.255.254.0".to_string()),
                auth: None,
                server_name: None,
                has_password: false,
                has_client_key: false,
            },
        );

        let cfg = core_mgr.generate_singbox_config(
            &main_profile,
            Some(&work_profile),
            RoutingMode::DomainRules,
            RuleAction::Vpn,
            &[],
            "1.1.1.1",
            "77.88.8.8",
            "rustybox-tun",
            1500,
            "info",
            false,
            &[],
        );

        assert_eq!(cfg["inbounds"][0]["mtu"], 1500);

        // Verify outbounds contains main "proxy"
        let outbounds = cfg["outbounds"].as_array().expect("outbounds");
        assert!(outbounds
            .iter()
            .any(|o| o["tag"] == "proxy" && o["type"] == "vless"));
        assert!(outbounds.iter().any(|o| o["tag"] == "direct"));

        // Verify endpoints contains work "work"
        let endpoints = cfg["endpoints"].as_array().expect("endpoints");
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0]["tag"], "work");
        assert_eq!(endpoints[0]["type"], "openvpn-client");

        // Verify routing rules contains work routing
        let rules = cfg["route"]["rules"].as_array().expect("route rules");
        assert!(rules.iter().any(|r| r["outbound"] == "work"));

        if core_mgr.find_binary().is_some() {
            let val_res = core_mgr.validate_config(&cfg);
            assert!(
                val_res.is_ok(),
                "Dual-VPN validation failed: {:?}",
                val_res.err()
            );
        }
    }

    #[test]
    fn test_generate_ssh_singbox_config() {
        let log_mgr = LogManager::new(100);
        let core_mgr = CoreManager::new(log_mgr);
        let profile = Profile::new_ssh(
            "Home SSH".to_string(),
            "185.227.174.2".to_string(),
            22,
            crate::profiles::SshConfig {
                user: "root".to_string(),
                password: Some("test-ssh-password".to_string()),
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

        let cfg = core_mgr.generate_singbox_config(
            &profile,
            None,
            RoutingMode::GlobalVpn,
            RuleAction::Vpn,
            &[],
            "1.1.1.1",
            "77.88.8.8",
            "rustybox-tun",
            9000,
            "info",
            false,
            &[],
        );

        // Primary outbound must be ssh
        let outbounds = cfg["outbounds"].as_array().expect("outbounds");
        let ssh_out = outbounds
            .iter()
            .find(|o| o["tag"] == "proxy")
            .expect("proxy outbound");
        assert_eq!(ssh_out["type"], "ssh");
        assert_eq!(ssh_out["server"], "185.227.174.2");
        assert_eq!(ssh_out["server_port"], 22);
        assert_eq!(ssh_out["user"], "root");
        assert_eq!(ssh_out["password"], "test-ssh-password");

        // Remote DNS must use TCP over SSH (UDP not supported by SSH direct-tcpip)
        assert_eq!(cfg["dns"]["servers"][0]["tag"], "dns-remote");
        assert_eq!(cfg["dns"]["servers"][0]["type"], "tcp");
        assert_eq!(cfg["inbounds"][0]["strict_route"], false);

        // Validate against actual sing-box binary if present
        if core_mgr.find_binary().is_some() {
            let val_res = core_mgr.validate_config(&cfg);
            assert!(
                val_res.is_ok(),
                "SSH sing-box validation failed: {:?}",
                val_res.err()
            );
        }
    }

    #[test]
    fn test_log_level_clamped_to_info_minimum() {
        let log_mgr = LogManager::default();
        let core_mgr = CoreManager::new(log_mgr);
        let profile = Profile::new_vless(
            "Test".to_string(),
            "example.com".to_string(),
            443,
            crate::profiles::VlessConfig {
                uuid: "b831381d-6324-4d53-ad4f-8cda98b3f811".to_string(),
                flow: None,
                network: Some("tcp".to_string()),
                tls: true,
                sni: Some("example.com".to_string()),
                fingerprint: Some("chrome".to_string()),
                reality: false,
                public_key: None,
                short_id: None,
                tls_fragment: false,
                ..Default::default()
            },
        );

        let err_cfg = core_mgr.generate_singbox_config(
            &profile,
            None,
            RoutingMode::DomainRules,
            RuleAction::Vpn,
            &[],
            "1.1.1.1",
            "77.88.8.8",
            "rustybox-tun",
            1500,
            "error",
            false,
            &[],
        );
        assert_eq!(err_cfg["log"]["level"], "info");

        let debug_cfg = core_mgr.generate_singbox_config(
            &profile,
            None,
            RoutingMode::DomainRules,
            RuleAction::Vpn,
            &[],
            "1.1.1.1",
            "77.88.8.8",
            "rustybox-tun",
            1500,
            "debug",
            false,
            &[],
        );
        assert_eq!(debug_cfg["log"]["level"], "debug");
    }

    #[test]
    fn test_generate_config_disable_ipv6() {
        let core_mgr = CoreManager::new(LogManager::default());
        let profile = Profile::new_vless(
            "Test".to_string(),
            "example.com".to_string(),
            443,
            crate::profiles::VlessConfig {
                uuid: "b831381d-6324-4d53-ad4f-8cda98b3f811".to_string(),
                flow: None,
                network: Some("tcp".to_string()),
                tls: true,
                sni: Some("example.com".to_string()),
                fingerprint: Some("chrome".to_string()),
                reality: false,
                public_key: None,
                short_id: None,
                tls_fragment: false,
                ..Default::default()
            },
        );

        let ipv6_enabled = core_mgr.generate_singbox_config(
            &profile,
            None,
            RoutingMode::DomainRules,
            RuleAction::Vpn,
            &[],
            "1.1.1.1",
            "77.88.8.8",
            "rustybox-tun",
            1500,
            "info",
            false,
            &[],
        );
        assert_eq!(
            ipv6_enabled["inbounds"][0]["address"],
            json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
        );
        assert!(ipv6_enabled["dns"]["strategy"].is_null());

        let ipv6_disabled = core_mgr.generate_singbox_config(
            &profile,
            None,
            RoutingMode::DomainRules,
            RuleAction::Vpn,
            &[],
            "1.1.1.1",
            "77.88.8.8",
            "rustybox-tun",
            1500,
            "info",
            true,
            &[],
        );
        assert_eq!(
            ipv6_disabled["inbounds"][0]["address"],
            json!(["172.19.0.1/30"])
        );
        assert_eq!(ipv6_disabled["inbounds"][0]["strict_route"], true);
        assert_eq!(ipv6_disabled["dns"]["strategy"], "ipv4_only");
    }

    #[test]
    fn test_vless_tls_fragment_config_generation() {
        let log_mgr = LogManager::default();
        let core_mgr = CoreManager::new(log_mgr);
        let profile = Profile::new_vless(
            "Fragmented REALITY".to_string(),
            "45.145.40.13".to_string(),
            443,
            VlessConfig {
                uuid: "b831381d-6324-4d53-ad4f-8cda98b3f811".to_string(),
                flow: Some("xtls-rprx-vision".to_string()),
                network: Some("tcp".to_string()),
                tls: true,
                sni: Some("192.0.2.1".to_string()),
                fingerprint: Some("firefox".to_string()),
                reality: true,
                public_key: Some("enlGdIoYJfgX5TRxi5iQnDDFG-6TVwrPLtj00OdXvlM".to_string()),
                short_id: Some("1234".to_string()),
                tls_fragment: true,
                ..Default::default()
            },
        );

        let cfg = core_mgr.generate_singbox_config(
            &profile,
            None,
            RoutingMode::GlobalVpn,
            RuleAction::Vpn,
            &[],
            "1.1.1.1",
            "77.88.8.8",
            "rustybox-tun",
            1500,
            "info",
            false,
            &[],
        );

        assert_eq!(cfg["outbounds"][0]["tls"]["fragment"], true);

        if core_mgr.find_binary().is_some() {
            let val_res = core_mgr.validate_config(&cfg);
            assert!(
                val_res.is_ok(),
                "Fragmented VLESS sing-box validation failed: {:?}",
                val_res.err()
            );
        }
    }

    #[test]
    fn test_tun_exclude_cidrs_added_and_validated() {
        let log_mgr = LogManager::default();
        let core_mgr = CoreManager::new(log_mgr.clone());
        let profile = Profile::new_shadowsocks(
            "Test SS".to_string(),
            "9.9.9.9".to_string(),
            8388,
            ShadowsocksConfig {
                method: "aes-256-gcm".to_string(),
                password: "pass".to_string(),
                has_password: false,
            },
        );

        let excludes = vec![
            "100.64.0.0/10".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
            "100.96.34.32".to_string(),
            "9.9.9.9/32".to_string(), // duplicate of server IP, should not be duplicated
            "not-an-ip".to_string(),  // invalid, should be ignored with warning
            "   ".to_string(),        // empty, should be ignored
        ];

        let cfg = core_mgr.generate_singbox_config(
            &profile,
            None,
            RoutingMode::GlobalVpn,
            RuleAction::Vpn,
            &[],
            "1.1.1.1",
            "77.88.8.8",
            "rustybox-tun",
            1500,
            "info",
            false,
            &excludes,
        );

        assert_eq!(
            cfg["inbounds"][0]["route_exclude_address"],
            json!([
                "9.9.9.9/32",
                "100.64.0.0/10",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "100.96.34.32/32"
            ])
        );

        if core_mgr.find_binary().is_some() {
            let val_res = core_mgr.validate_config(&cfg);
            assert!(
                val_res.is_ok(),
                "TUN exclude CIDR sing-box validation failed: {:?}",
                val_res.err()
            );
        }
    }

    #[test]
    fn test_upstream_health_detection() {
        let log_mgr = LogManager::default();
        let core_mgr = CoreManager::new(log_mgr);

        let direct_err = "ERROR [123 5.0s] connection: open connection to 192.168.1.55:2283 using outbound/direct[direct]: dial tcp 192.168.1.55:2283: i/o timeout";
        assert!(classify_upstream_error(direct_err).is_none());

        let proxy_err = "ERROR [456 5.0s] connection: open connection to 142.251.38.106:443 using outbound/vless[proxy]: dial tcp 45.145.40.13:443: i/o timeout";
        let dns_err = "ERROR [789 5.0s] dns: exchange failed for connectivity-check.ubuntu.com. IN A: dial UDP connection: dial tcp 45.145.40.13:443: i/o timeout";

        assert!(classify_upstream_error(proxy_err).is_some());
        assert!(classify_upstream_error(dns_err).is_some());

        record_upstream_health_line(&core_mgr.upstream_health, direct_err);
        assert!(core_mgr.get_upstream_warning().is_none());

        record_upstream_health_line(&core_mgr.upstream_health, proxy_err);
        record_upstream_health_line(&core_mgr.upstream_health, dns_err);
        assert!(core_mgr.get_upstream_warning().is_none());

        record_upstream_health_line(&core_mgr.upstream_health, proxy_err);
        let warning = core_mgr.get_upstream_warning();
        assert!(warning.is_some());
        assert!(warning.unwrap().contains("not responding"));

        core_mgr.reset_upstream_health();
        assert!(core_mgr.get_upstream_warning().is_none());
    }

    #[test]
    fn test_generate_singbox_config_with_xray_bridge() {
        let log_mgr = LogManager::default();
        let core_mgr = CoreManager::new(log_mgr);

        let uri = "vless://b831381d-6324-4d53-ad4f-8cda98b3f811@185.93.33.33:554?encryption=mlkem768x25519plus.random.0rtt.TESTKEY123456&security=none&type=tcp&flow=xtls-rprx-vision&fm=%7B%22tcp%22%3A%5B%7B%22type%22%3A%22header-custom%22%2C%22settings%22%3A%7B%22clients%22%3A%5B%5B%7B%22type%22%3A%22hex%22%2C%22packet%22%3A%224f5054494f4e53%22%7D%5D%5D%7D%7D%5D%7D#Gemini";
        let profile = crate::profiles::parse_profile_uri(uri).expect("should parse Gemini URI");
        assert!(profile.requires_xray());

        let mut bridges = HashMap::new();
        bridges.insert("proxy", 18080);

        let cfg = core_mgr.generate_singbox_config_with_xray(
            &profile,
            None,
            RoutingMode::GlobalVpn,
            RuleAction::Vpn,
            &[],
            "1.1.1.1",
            "77.88.8.8",
            "rustybox-tun",
            1500,
            "info",
            true,
            &[],
            &bridges,
        );

        let proxy_out = &cfg["outbounds"][0];
        assert_eq!(proxy_out["type"], "socks");
        assert_eq!(proxy_out["tag"], "proxy");
        assert_eq!(proxy_out["server"], "127.0.0.1");
        assert_eq!(proxy_out["server_port"], 18080);
        assert_eq!(proxy_out["version"], "5");
        assert_eq!(proxy_out["inet4_bind_address"], "127.0.0.1");

        // Ensure remote Xray server IP is still excluded from TUN to avoid routing loops
        let excludes = cfg["inbounds"][0]["route_exclude_address"]
            .as_array()
            .expect("route_exclude_address must be an array");
        assert!(excludes.iter().any(|v| v == "185.93.33.33/32"));

        if core_mgr.find_binary().is_some() {
            let val_res = core_mgr.validate_config(&cfg);
            assert!(
                val_res.is_ok(),
                "sing-box Xray bridge config failed validation: {:?}",
                val_res.err()
            );
        }
    }
}
