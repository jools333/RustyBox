use crate::config::ConfigManager;
use crate::core::CoreManager;
use crate::logging::LogManager;
use crate::profiles::{Profile, ProfileManager, ProtocolConfig};
use crate::routing::RoutingManager;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};
use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq)]
pub enum VpnError {
    #[error("No active profile selected")]
    NoActiveProfile,
    #[error("Invalid state transition from {0} to {1}")]
    InvalidTransition(String, String),
    #[error("Core error: {0}")]
    Core(String),
    #[error("Already connecting or connected")]
    AlreadyActive,
    #[error("Lock error: {0}")]
    Lock(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Disconnected,
    Starting,
    Connected,
    Stopping,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionStatus {
    pub state: ConnectionState,
    pub active_profile: Option<Profile>,
    #[serde(default)]
    pub work_profile: Option<Profile>,
    pub connected_since: Option<DateTime<Utc>>,
    pub error_message: Option<String>,
    #[serde(default)]
    pub upstream_warning: Option<String>,
}

#[derive(Clone)]
pub struct ConnectionManager {
    state: Arc<RwLock<ConnectionState>>,
    connected_since: Arc<RwLock<Option<DateTime<Utc>>>>,
    last_error: Arc<RwLock<Option<String>>>,
    profile_manager: ProfileManager,
    routing_manager: RoutingManager,
    config_manager: ConfigManager,
    core_manager: CoreManager,
    log_manager: LogManager,
}

impl ConnectionManager {
    pub fn new(
        profile_manager: ProfileManager,
        routing_manager: RoutingManager,
        config_manager: ConfigManager,
        core_manager: CoreManager,
        log_manager: LogManager,
    ) -> Self {
        Self {
            state: Arc::new(RwLock::new(ConnectionState::Disconnected)),
            connected_since: Arc::new(RwLock::new(None)),
            last_error: Arc::new(RwLock::new(None)),
            profile_manager,
            routing_manager,
            config_manager,
            core_manager,
            log_manager,
        }
    }

    pub fn get_state(&self) -> ConnectionState {
        self.state
            .read()
            .map(|s| s.clone())
            .unwrap_or(ConnectionState::Error)
    }

    pub fn get_status(&self) -> ConnectionStatus {
        let mut state = self.get_state();

        // The core can die on its own (TUN setup failure, server unreachable in
        // a fatal way, crash). Without this check the UI keeps showing
        // "Connected" while the system silently falls back to the ISP route.
        if state == ConnectionState::Connected && !self.core_manager.is_running() {
            let reason = self.core_manager.take_exit_error().unwrap_or_else(|| {
                "sing-box core stopped unexpectedly, traffic is no longer routed through the VPN"
                    .to_string()
            });
            self.set_error(&format!("VPN disconnected unexpectedly: {}", reason));
            state = ConnectionState::Error;
        }

        let connected_since = self.connected_since.read().ok().and_then(|t| *t);
        let error_message = self.last_error.read().ok().and_then(|e| e.clone());
        let cfg = self.config_manager.get_config();
        let active_profile = cfg
            .active_profile_id
            .as_deref()
            .and_then(|id| self.profile_manager.get(id))
            .map(|p| p.redacted_for_ui());
        let work_profile = if cfg.work_profile_enabled {
            cfg.work_profile_id
                .as_deref()
                .filter(|id| Some(*id) != cfg.active_profile_id.as_deref())
                .and_then(|id| self.profile_manager.get(id))
                .map(|p| p.redacted_for_ui())
        } else {
            None
        };

        let upstream_warning = if state == ConnectionState::Connected {
            self.core_manager.get_upstream_warning()
        } else {
            None
        };

        ConnectionStatus {
            state,
            active_profile,
            work_profile,
            connected_since,
            error_message,
            upstream_warning,
        }
    }

    pub async fn connect(&self) -> Result<(), VpnError> {
        {
            let mut state = self
                .state
                .write()
                .map_err(|e| VpnError::Lock(e.to_string()))?;
            match *state {
                ConnectionState::Disconnected | ConnectionState::Error => {
                    *state = ConnectionState::Starting;
                }
                ConnectionState::Starting | ConnectionState::Connected => {
                    return Err(VpnError::AlreadyActive);
                }
                ConnectionState::Stopping => {
                    return Err(VpnError::InvalidTransition(
                        "Stopping".to_string(),
                        "Starting".to_string(),
                    ));
                }
            }
        }

        if let Ok(mut lock) = self.last_error.write() {
            *lock = None;
        }
        self.log_manager
            .add_log("info", "Initiating VPN connection...");

        let cfg = self.config_manager.get_config();
        let profile = match cfg
            .active_profile_id
            .as_deref()
            .and_then(|id| self.profile_manager.get(id))
        {
            Some(p) => p,
            None => {
                let err_msg = "Cannot connect: No active server profile selected".to_string();
                self.set_error(&err_msg);
                return Err(VpnError::NoActiveProfile);
            }
        };

        let work_profile = if cfg.work_profile_enabled {
            cfg.work_profile_id
                .as_deref()
                .filter(|id| Some(*id) != cfg.active_profile_id.as_deref())
                .and_then(|id| self.profile_manager.get(id))
        } else {
            None
        };

        // Validate OpenVPN certificate readiness
        if let ProtocolConfig::Openvpn(ref ovpn) = profile.protocol {
            if ovpn.ca_cert.is_none() && ovpn.tls_auth.is_none() && ovpn.tls_crypt.is_none() {
                let err_msg = format!(
                    "OpenVPN profile '{}' is missing CA certificate. Please re-import the .ovpn file using the 'Import .ovpn' button.",
                    profile.name
                );
                self.set_error(&err_msg);
                return Err(VpnError::Core(err_msg));
            }
        }
        // Validate SSH authentication readiness
        if let ProtocolConfig::Ssh(ref ssh) = profile.protocol {
            let has_pwd = ssh
                .password
                .as_deref()
                .map(|p| !p.is_empty())
                .unwrap_or(false);
            let has_key = ssh
                .private_key
                .as_deref()
                .map(|k| !k.trim().is_empty())
                .unwrap_or(false);
            let has_key_path = ssh
                .private_key_path
                .as_deref()
                .map(|p| !p.trim().is_empty())
                .unwrap_or(false);
            if !has_pwd && !has_key && !has_key_path {
                let err_msg = format!(
                    "SSH profile '{}' requires a password or private key. Edit the profile to add credentials.",
                    profile.name
                );
                self.set_error(&err_msg);
                return Err(VpnError::Core(err_msg));
            }
        }
        if let Some(ref work) = work_profile {
            if let ProtocolConfig::Openvpn(ref ovpn) = work.protocol {
                if ovpn.ca_cert.is_none() && ovpn.tls_auth.is_none() && ovpn.tls_crypt.is_none() {
                    let err_msg = format!(
                        "Work OpenVPN profile '{}' is missing CA certificate. Please re-import the .ovpn file using the 'Import .ovpn' button.",
                        work.name
                    );
                    self.set_error(&err_msg);
                    return Err(VpnError::Core(err_msg));
                }
            }
        }

        if let Some(ref work) = work_profile {
            self.log_manager.add_log(
                "info",
                &format!(
                    "Dual-VPN enabled: Primary '{}' ({:?}) + Work '{}' ({:?})",
                    profile.name, profile.protocol, work.name, work.protocol
                ),
            );
        } else if profile.only_network_resources {
            self.log_manager.add_log(
                "info",
                &format!(
                    "VPN profile '{}' is in split-tunnel mode (only corporate network resources)",
                    profile.name
                ),
            );
        }

        let rules = self.routing_manager.get_rules();

        let mut xray_bridge_ports: std::collections::HashMap<&str, u16> =
            std::collections::HashMap::new();
        let mut xray_targets: Vec<crate::core::xray::XrayBridgeTarget<'_>> = Vec::new();

        if profile.requires_xray() {
            let port = match crate::core::xray::pick_free_loopback_port() {
                Ok(p) => p,
                Err(e) => {
                    let err_msg = format!("Failed to allocate local port for Xray bridge: {}", e);
                    self.set_error(&err_msg);
                    return Err(VpnError::Core(err_msg));
                }
            };
            xray_bridge_ports.insert("proxy", port);
            xray_targets.push(crate::core::xray::XrayBridgeTarget {
                tag: "proxy",
                profile: &profile,
                local_port: port,
            });
        }

        if let Some(ref work) = work_profile {
            if work.requires_xray() {
                let port = match crate::core::xray::pick_free_loopback_port() {
                    Ok(p) => p,
                    Err(e) => {
                        let err_msg =
                            format!("Failed to allocate local port for Work Xray bridge: {}", e);
                        self.set_error(&err_msg);
                        return Err(VpnError::Core(err_msg));
                    }
                };
                xray_bridge_ports.insert("work", port);
                xray_targets.push(crate::core::xray::XrayBridgeTarget {
                    tag: "work",
                    profile: work,
                    local_port: port,
                });
            }
        }

        let (xray_config, xray_ports) = if !xray_targets.is_empty() {
            let ports: Vec<u16> = xray_targets.iter().map(|t| t.local_port).collect();
            self.log_manager.add_log(
                "info",
                &format!(
                    "Profile requires Xray-core (VLESS Encryption / finalmask); using local SOCKS5 bridge on port(s) {:?}",
                    ports
                ),
            );
            match crate::core::xray::generate_xray_config(&xray_targets, &cfg.log_level) {
                Ok(xcfg) => (Some(xcfg), ports),
                Err(e) => {
                    let err_msg = format!("Failed to generate Xray config: {}", e);
                    self.set_error(&err_msg);
                    return Err(VpnError::Core(err_msg));
                }
            }
        } else {
            (None, Vec::new())
        };

        let singbox_config = self.core_manager.generate_singbox_config_with_xray(
            &profile,
            work_profile.as_ref(),
            cfg.routing_mode,
            cfg.default_route_action,
            &rules,
            &cfg.remote_dns,
            &cfg.direct_dns,
            &cfg.tun_interface_name,
            cfg.tun_mtu,
            &cfg.log_level,
            cfg.disable_ipv6,
            &cfg.tun_exclude_cidrs,
            &xray_bridge_ports,
        );

        match self
            .core_manager
            .start_core_with_xray(singbox_config, xray_config, xray_ports)
            .await
        {
            Ok(_) => {
                if let Ok(mut state) = self.state.write() {
                    *state = ConnectionState::Connected;
                }
                if let Ok(mut lock) = self.connected_since.write() {
                    *lock = Some(Utc::now());
                }
                if let Some(ref work) = work_profile {
                    self.log_manager.add_log(
                        "info",
                        &format!(
                            "Dual-VPN connected: Primary '{}' + Work '{}'",
                            profile.name, work.name
                        ),
                    );
                } else {
                    self.log_manager.add_log(
                        "info",
                        &format!("VPN connected successfully to '{}'", profile.name),
                    );
                }
                Ok(())
            }
            Err(e) => {
                let err_msg = format!("VPN core start failed: {}", e);
                self.set_error(&err_msg);
                Err(VpnError::Core(e.to_string()))
            }
        }
    }

    pub async fn disconnect(&self) -> Result<(), VpnError> {
        {
            let mut state = self
                .state
                .write()
                .map_err(|e| VpnError::Lock(e.to_string()))?;
            match *state {
                ConnectionState::Connected | ConnectionState::Starting => {
                    *state = ConnectionState::Stopping;
                }
                ConnectionState::Disconnected => {
                    return Ok(());
                }
                ConnectionState::Stopping => {
                    return Ok(());
                }
                ConnectionState::Error => {
                    *state = ConnectionState::Disconnected;
                    if let Ok(mut cs) = self.connected_since.write() {
                        *cs = None;
                    }
                    return Ok(());
                }
            }
        }

        self.log_manager.add_log("info", "Disconnecting VPN...");

        let res = self.core_manager.stop_core().await;

        if let Ok(mut state) = self.state.write() {
            *state = ConnectionState::Disconnected;
        }
        if let Ok(mut cs) = self.connected_since.write() {
            *cs = None;
        }

        match res {
            Ok(_) => {
                self.log_manager.add_log("info", "VPN disconnected");
                Ok(())
            }
            Err(e) => {
                self.log_manager
                    .add_log("warn", &format!("Core stop returned: {}", e));
                Ok(())
            }
        }
    }

    pub async fn switch_profile(&self, new_profile_id: &str) -> Result<(), VpnError> {
        let is_connected = {
            let state = self.get_state();
            state == ConnectionState::Connected || state == ConnectionState::Starting
        };

        if is_connected {
            self.log_manager.add_log(
                "info",
                "Switching active profile on connected VPN: stopping current connection first...",
            );
            self.disconnect().await?;
        }

        self.config_manager
            .update(|c| {
                c.active_profile_id = Some(new_profile_id.to_string());
            })
            .map_err(|e| VpnError::Core(format!("Failed to save active profile: {}", e)))?;

        if is_connected {
            self.connect().await?;
        }

        Ok(())
    }

    pub async fn reconnect(&self) -> Result<(), VpnError> {
        let is_connected = {
            let state = self.get_state();
            state == ConnectionState::Connected || state == ConnectionState::Starting
        };

        if is_connected {
            self.log_manager
                .add_log("info", "Reconnecting VPN to apply configuration updates...");
            self.disconnect().await?;
            self.connect().await?;
        }

        Ok(())
    }

    fn set_error(&self, message: &str) {
        if let Ok(mut state) = self.state.write() {
            *state = ConnectionState::Error;
        }
        if let Ok(mut cs) = self.connected_since.write() {
            *cs = None;
        }
        if let Ok(mut err) = self.last_error.write() {
            *err = Some(message.to_string());
        }
        self.log_manager.add_log("error", message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn setup_test_manager() -> ConnectionManager {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.json");
        let log_mgr = LogManager::default();
        let profile_mgr = ProfileManager::default();
        let routing_mgr = RoutingManager::default();
        let config_mgr = ConfigManager::new(path);
        let core_mgr = CoreManager::new(log_mgr.clone());

        ConnectionManager::new(profile_mgr, routing_mgr, config_mgr, core_mgr, log_mgr)
    }

    #[tokio::test]
    async fn test_initial_state_disconnected() {
        let mgr = setup_test_manager();
        assert_eq!(mgr.get_state(), ConnectionState::Disconnected);
        let status = mgr.get_status();
        assert_eq!(status.state, ConnectionState::Disconnected);
        assert!(status.connected_since.is_none());
    }

    #[tokio::test]
    async fn test_connect_without_profile_fails_gracefully() {
        let mgr = setup_test_manager();
        let res = mgr.connect().await;
        assert!(matches!(res, Err(VpnError::NoActiveProfile)));
        assert_eq!(mgr.get_state(), ConnectionState::Error);
        assert!(mgr.get_status().error_message.is_some());
    }

    #[tokio::test]
    async fn test_repeated_connect_prevented() {
        let mgr = setup_test_manager();
        *mgr.state.write().unwrap() = ConnectionState::Starting;
        let res = mgr.connect().await;
        assert_eq!(res, Err(VpnError::AlreadyActive));
    }

    #[tokio::test]
    async fn test_disconnect_from_error_resets_to_disconnected() {
        let mgr = setup_test_manager();
        *mgr.state.write().unwrap() = ConnectionState::Error;
        mgr.disconnect().await.unwrap();
        assert_eq!(mgr.get_state(), ConnectionState::Disconnected);
    }

    #[tokio::test]
    async fn test_connected_state_detects_dead_core() {
        let mgr = setup_test_manager();
        *mgr.state.write().unwrap() = ConnectionState::Connected;

        // No core process exists, so the status must not keep reporting Connected.
        let status = mgr.get_status();
        assert_eq!(status.state, ConnectionState::Error);
        assert!(status
            .error_message
            .as_deref()
            .unwrap_or_default()
            .contains("unexpectedly"));
        assert!(status.connected_since.is_none());
    }
}
