use crate::profiles::Profile;
use crate::routing::{RoutingRule, RuleAction};
use crate::secrets::{write_secure_file, SecretVault};
use crate::subscriptions::Subscription;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("Failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("Failed to parse config JSON: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("Config file is corrupted. Preserved backup at: {0}")]
    Corrupted(String),
    #[error("Lock error: {0}")]
    Lock(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    #[default]
    DomainRules,
    GlobalVpn,
    GlobalDirect,
}

fn default_true() -> bool {
    true
}

fn default_tun_mtu() -> u32 {
    1500
}

fn default_tun_exclude_cidrs() -> Vec<String> {
    vec![
        "100.64.0.0/10".to_string(),
        "172.16.0.0/12".to_string(),
        "192.168.0.0/16".to_string(),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AppConfig {
    pub version: u32,
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub work_profile_id: Option<String>,
    #[serde(default)]
    pub work_profile_enabled: bool,
    pub routing_mode: RoutingMode,
    pub default_route_action: RuleAction,
    pub rules: Vec<RoutingRule>,
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    pub remote_dns: String,
    pub direct_dns: String,
    pub close_to_tray: bool,
    pub singbox_path: Option<String>,
    pub tun_interface_name: String,
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: u32,
    pub log_level: String,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub auto_start: bool,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default)]
    pub disable_ipv6: bool,
    #[serde(default = "default_tun_exclude_cidrs")]
    pub tun_exclude_cidrs: Vec<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: 1,
            active_profile_id: None,
            work_profile_id: None,
            work_profile_enabled: false,
            routing_mode: RoutingMode::DomainRules,
            default_route_action: RuleAction::Vpn,
            rules: vec![
                RoutingRule::new("*.local", RuleAction::Direct),
                RoutingRule::new("localhost", RuleAction::Direct),
            ],
            profiles: vec![],
            subscriptions: vec![],
            remote_dns: "1.1.1.1".to_string(),
            direct_dns: "77.88.8.8".to_string(),
            close_to_tray: true,
            singbox_path: None,
            tun_interface_name: if cfg!(target_os = "macos") {
                String::new()
            } else {
                "rustybox-tun".to_string()
            },
            tun_mtu: 1500,
            log_level: "info".to_string(),
            auto_check_updates: true,
            auto_start: false,
            auto_connect: false,
            disable_ipv6: false,
            tun_exclude_cidrs: default_tun_exclude_cidrs(),
        }
    }
}

impl AppConfig {
    pub fn redacted_for_ui(&self) -> Self {
        let mut copy = self.clone();
        copy.profiles = copy.profiles.iter().map(|p| p.redacted_for_ui()).collect();
        copy
    }

    /// Returns true if any setting that affects the running `sing-box` core
    /// (TUN, routing, DNS, profiles, binary path, log level) differs from `other`.
    pub fn requires_core_reload(&self, other: &Self) -> bool {
        self.active_profile_id != other.active_profile_id
            || self.work_profile_id != other.work_profile_id
            || self.work_profile_enabled != other.work_profile_enabled
            || self.routing_mode != other.routing_mode
            || self.default_route_action != other.default_route_action
            || self.rules != other.rules
            || self.profiles != other.profiles
            || self.remote_dns != other.remote_dns
            || self.direct_dns != other.direct_dns
            || self.singbox_path != other.singbox_path
            || self.tun_interface_name != other.tun_interface_name
            || self.tun_mtu != other.tun_mtu
            || self.log_level != other.log_level
            || self.disable_ipv6 != other.disable_ipv6
            || self.tun_exclude_cidrs != other.tun_exclude_cidrs
    }
}

#[derive(Clone)]
pub struct ConfigManager {
    config: Arc<RwLock<AppConfig>>,
    path: Arc<RwLock<PathBuf>>,
    vault: SecretVault,
}

impl ConfigManager {
    pub fn new(path: PathBuf) -> Self {
        let vault = SecretVault::new();
        if let Some(dir) = path.parent() {
            vault.init_for_dir(dir);
        }
        let cfg = Self::load_or_default(&path, &vault);
        Self {
            config: Arc::new(RwLock::new(cfg)),
            path: Arc::new(RwLock::new(path)),
            vault,
        }
    }

    pub fn set_path(&self, new_path: PathBuf) {
        if let Some(dir) = new_path.parent() {
            self.vault.init_for_dir(dir);
        }
        let cfg = Self::load_or_default(&new_path, &self.vault);
        if let Ok(mut p) = self.path.write() {
            *p = new_path;
        }
        if let Ok(mut c) = self.config.write() {
            *c = cfg;
        }
    }

    #[cfg(all(feature = "gui", target_os = "android"))]
    pub fn init_android_vault(&self, handle: &tauri::AppHandle) {
        let path = self
            .path
            .read()
            .map(|p| p.clone())
            .unwrap_or_else(|_| Self::default_path());
        if let Some(dir) = path.parent() {
            self.vault.init_android(handle, dir);
        }
        let cfg = Self::load_or_default(&path, &self.vault);
        if let Ok(mut c) = self.config.write() {
            *c = cfg.clone();
        }
        // Re-save to migrate any legacy plaintext secrets to encrypted form
        if !cfg.profiles.is_empty() {
            let _ = self.save_config(cfg);
        }
    }

    pub fn default_path() -> PathBuf {
        let base_dir = dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("rustybox");
        let _ = fs::create_dir_all(&base_dir);
        base_dir.join("config.json")
    }

    pub fn get_config(&self) -> AppConfig {
        self.config.read().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn get(&self) -> AppConfig {
        self.get_config()
    }

    pub fn save_config(&self, new_config: AppConfig) -> Result<(), ConfigError> {
        let mut disk_config = new_config.clone();
        for profile in &mut disk_config.profiles {
            self.vault.encrypt_profile(profile);
        }
        let json = serde_json::to_string_pretty(&disk_config)?;
        let path = self
            .path
            .read()
            .map(|p| p.clone())
            .unwrap_or_else(|_| Self::default_path());
        write_secure_file(&path, json.as_bytes())?;
        if let Ok(mut lock) = self.config.write() {
            *lock = new_config;
        }
        Ok(())
    }

    pub fn update<F>(&self, f: F) -> Result<(), ConfigError>
    where
        F: FnOnce(&mut AppConfig),
    {
        let mut cfg = self.get_config();
        f(&mut cfg);
        self.save_config(cfg)
    }

    fn load_or_default(path: &Path, vault: &SecretVault) -> AppConfig {
        if !path.exists() {
            return AppConfig::default();
        }

        match fs::read_to_string(path) {
            Ok(content) => match serde_json::from_str::<AppConfig>(&content) {
                Ok(mut config) => {
                    if config.version < 1 {
                        config.version = 1;
                    }
                    for profile in &mut config.profiles {
                        vault.decrypt_profile(profile);
                    }
                    config
                }
                Err(err) => {
                    tracing::error!("Config file parse error: {}", err);
                    let backup_name = format!(
                        "{}.corrupt.{}",
                        path.display(),
                        chrono::Utc::now().timestamp()
                    );
                    let _ = fs::copy(path, &backup_name);
                    tracing::warn!("Saved corrupted config copy to {}", backup_name);
                    AppConfig::default()
                }
            },
            Err(err) => {
                tracing::error!("Failed to read config file {}: {}", path.display(), err);
                AppConfig::default()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_config_save_load() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.json");

        let mgr = ConfigManager::new(path.clone());
        let mut cfg = mgr.get_config();
        cfg.close_to_tray = false;
        cfg.auto_connect = true;
        cfg.remote_dns = "8.8.8.8".to_string();
        cfg.auto_start = true;
        cfg.tun_mtu = 1420;
        cfg.disable_ipv6 = true;
        mgr.save_config(cfg.clone()).unwrap();

        let mgr2 = ConfigManager::new(path);
        let loaded = mgr2.get_config();
        assert!(!loaded.close_to_tray);
        assert!(loaded.auto_connect);
        assert_eq!(loaded.remote_dns, "8.8.8.8");
        assert!(loaded.auto_start);
        assert_eq!(loaded.tun_mtu, 1420);
        assert!(loaded.disable_ipv6);
    }

    #[test]
    fn test_corrupt_config_backup() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(&path, "{ invalid_json: ").unwrap();

        let mgr = ConfigManager::new(path.clone());
        let cfg = mgr.get_config();
        assert_eq!(cfg.version, 1);
        assert!(path.exists());
    }

    #[test]
    fn test_requires_core_reload() {
        let base = AppConfig::default();
        let mut ui_only = base.clone();
        ui_only.close_to_tray = !base.close_to_tray;
        ui_only.auto_check_updates = !base.auto_check_updates;
        ui_only.auto_start = !base.auto_start;
        ui_only.auto_connect = !base.auto_connect;
        assert!(!base.requires_core_reload(&ui_only));

        let mut core_changed = base.clone();
        core_changed
            .tun_exclude_cidrs
            .push("10.0.0.0/8".to_string());
        assert!(base.requires_core_reload(&core_changed));

        let mut dns_changed = base.clone();
        dns_changed.remote_dns = "8.8.8.8".to_string();
        assert!(base.requires_core_reload(&dns_changed));
    }
}
