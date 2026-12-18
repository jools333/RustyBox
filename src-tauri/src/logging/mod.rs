use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::File;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub timestamp: DateTime<Utc>,
    pub level: String,
    pub message: String,
}

#[derive(Clone)]
pub struct LogManager {
    entries: Arc<RwLock<VecDeque<LogEntry>>>,
    max_entries: usize,
    file: Arc<Mutex<Option<File>>>,
    log_path: Arc<PathBuf>,
}

impl Default for LogManager {
    fn default() -> Self {
        Self::new(1000)
    }
}

/// Picks a writable location for the on-disk log.
///
/// The repository-local path is kept for development convenience, but it is a
/// mapped network drive (`Z:`) that does not exist in elevated processes.
/// Falling back to the per-user config directory guarantees that logs survive
/// when the app runs as Administrator, which is required for TUN mode.
fn resolve_log_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let dev_path = PathBuf::from("z:\\jvpn\\singbox.log");
        if dev_path
            .parent()
            .map(|parent| parent.exists())
            .unwrap_or(false)
        {
            return dev_path;
        }
    }

    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("rustybox")
        .join("singbox.log")
}

fn open_log_file(path: &PathBuf) -> Option<File> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .ok()
}

impl LogManager {
    pub fn new(max_entries: usize) -> Self {
        let log_path = resolve_log_path();
        let file = open_log_file(&log_path);
        Self {
            entries: Arc::new(RwLock::new(VecDeque::with_capacity(max_entries))),
            max_entries,
            file: Arc::new(Mutex::new(file)),
            log_path: Arc::new(log_path),
        }
    }

    /// Path of the log file currently in use (may be used for diagnostics).
    pub fn log_path(&self) -> &PathBuf {
        &self.log_path
    }

    pub fn add_log(&self, level: &str, raw_message: &str) {
        let masked = mask_secrets(raw_message);

        // Serialize writes: several sing-box reader tasks log concurrently and
        // unsynchronized appends produced interleaved, unreadable lines.
        if let Ok(mut file) = self.file.lock() {
            if let Some(file) = file.as_mut() {
                use std::io::Write;
                let _ = writeln!(file, "[{}] [{}] {}", Utc::now().to_rfc3339(), level, masked);
                let _ = file.flush();
            }
        }

        if let Ok(mut entries) = self.entries.write() {
            if entries.len() >= self.max_entries {
                entries.pop_front();
            }
            entries.push_back(LogEntry {
                timestamp: Utc::now(),
                level: level.to_string(),
                message: masked,
            });
        }
    }

    pub fn get_logs(&self) -> Vec<LogEntry> {
        self.entries
            .read()
            .map(|e| e.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut entries) = self.entries.write() {
            entries.clear();
        }
    }

    pub fn export_diagnostic_report(&self, os_info: &str, core_version: &str) -> String {
        let logs = self.get_logs();
        let mut report = String::new();
        report.push_str("=== RustyBox Diagnostic Report ===\n");
        report.push_str(&format!("Generated: {}\n", Utc::now().to_rfc3339()));
        report.push_str(&format!("OS: {}\n", os_info));
        report.push_str(&format!("Core: {}\n", core_version));
        report.push_str(&format!("Log file: {}\n", self.log_path.display()));
        report.push_str("=== Recent Logs ===\n");
        for log in logs {
            report.push_str(&format!(
                "[{}] [{}] {}\n",
                log.timestamp.format("%Y-%m-%d %H:%M:%S"),
                log.level,
                log.message
            ));
        }
        report
    }
}

/// Masks UUIDs, passwords, private/public keys, and URI credentials from text
pub fn mask_secrets(input: &str) -> String {
    let mut out = input.to_string();

    // Mask UUIDs (standard 36-char format)
    if let Ok(re_uuid) =
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
    {
        out = re_uuid.replace_all(&out, "[MASKED-UUID]").to_string();
    }

    // Mask password fields in JSON or key-value format: "password": "...", password="...", password=...
    if let Ok(re_pwd) = Regex::new(r#"(?i)("?password"?\s*[:=]\s*"?)[^"&\s\r\n]+("?)"#) {
        out = re_pwd.replace_all(&out, "${1}******${2}").to_string();
    }

    // Mask JSON reality public_key / publicKey fields: "public_key": "..." or "publicKey": "..."
    if let Ok(re_key) = Regex::new(r#"(?i)("(?:public_key|publicKey)"\s*:\s*")[^"]+(")"#) {
        out = re_key.replace_all(&out, "${1}[MASKED-KEY]${2}").to_string();
    }

    // Mask VLESS Encryption keys in JSON ("encryption": "mlkem768...") and URIs (encryption=mlkem768...)
    if let Ok(re_enc_json) = Regex::new(r#"(?i)("encryption"\s*:\s*")([^"]{12,})(")"#) {
        out = re_enc_json
            .replace_all(&out, "${1}[MASKED-KEY]${3}")
            .to_string();
    }
    if let Ok(re_enc_uri) = Regex::new(r#"(?i)(encryption=)([^& \n\r\t]{12,})"#) {
        out = re_enc_uri.replace_all(&out, "${1}[MASKED-KEY]").to_string();
    }

    // Mask JSON reality private_key fields: "private_key": "..."
    if let Ok(re_priv) = Regex::new(r#"(?i)("private_key"\s*:\s*")[^"]+(")"#) {
        out = re_priv
            .replace_all(&out, "${1}[MASKED-PRIVATE-KEY]${2}")
            .to_string();
    }

    // Mask JSON private_key_passphrase fields: "private_key_passphrase": "..."
    if let Ok(re_passphrase) = Regex::new(r#"(?i)("private_key_passphrase"\s*:\s*")[^"]+(")"#) {
        out = re_passphrase
            .replace_all(&out, "${1}******${2}")
            .to_string();
    }

    // Mask URI reality pbk parameter: pbk=...
    if let Ok(re_pbk) = Regex::new(r#"(?i)(pbk=)[^& \n\r\t]+"#) {
        out = re_pbk.replace_all(&out, "${1}[MASKED-KEY]").to_string();
    }

    // Mask Shadowsocks URI payload: ss://[credentials]@...
    if let Ok(re_ss) = Regex::new(r#"(?i)ss://([^@\s\r\n]+)@"#) {
        out = re_ss
            .replace_all(&out, "ss://[MASKED-CREDENTIALS]@")
            .to_string();
    }

    // Mask SSH URI password: ssh://user:password@...
    if let Ok(re_ssh) = Regex::new(r#"(?i)ssh://([^:@\s\r\n]+):([^@\s\r\n]+)@"#) {
        out = re_ssh.replace_all(&out, "ssh://${1}:******@").to_string();
    }

    // Mask PEM private keys (e.g. OpenVPN client_key)
    if let Ok(re_pem_key) = Regex::new(
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    ) {
        out = re_pem_key
            .replace_all(&out, "[MASKED-PRIVATE-KEY]")
            .to_string();
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mask_uuid() {
        let text = "Connecting with uuid a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d to server";
        let masked = mask_secrets(text);
        assert!(!masked.contains("a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d"));
        assert!(masked.contains("[MASKED-UUID]"));
    }

    #[test]
    fn test_mask_password() {
        let text = r#"{"type": "shadowsocks", "password": "SuperSecretPassword123"}"#;
        let masked = mask_secrets(text);
        assert!(!masked.contains("SuperSecretPassword123"));
        assert!(masked.contains("******"));
    }

    #[test]
    fn test_mask_reality_key() {
        let text = r#"{"reality": {"public_key": "enlGdIoYJfgX5TRxi5iQnDDFG-6TVwrPLtj00OdXvlM"}}"#;
        let masked = mask_secrets(text);
        assert!(!masked.contains("enlGdIoYJfgX5TRxi5iQnDDFG-6TVwrPLtj00OdXvlM"));
        assert!(masked.contains("[MASKED-KEY]"));
    }

    #[test]
    fn test_mask_vless_uri_pbk() {
        let uri = "vless://user@host:443?pbk=enlGdIoYJfgX5TRxi5iQnDDFG&sid=1234#Test";
        let masked = mask_secrets(uri);
        assert!(!masked.contains("enlGdIoYJfgX5TRxi5iQnDDFG"));
        assert!(masked.contains("pbk=[MASKED-KEY]"));
    }

    #[test]
    fn test_mask_shadowsocks_uri() {
        let uri = "ss://2022-blake3-aes-256-gcm:eJLKUbnWBkXSgMfvFhOkm8kwNPl276dlduExy7WRDdY%3D%3Akuud4PF5VKYiaspCvsZ4qNaqZGI4MAQkNM8AaIKtT%2Fg%3D@jools.com.ru:39674#z041uzf1";
        let masked = mask_secrets(uri);
        assert!(!masked.contains("eJLKUbnWBkXSgMfvFhOkm8kwNPl276dlduExy7WRDdY"));
        assert!(masked.contains("ss://[MASKED-CREDENTIALS]@jools.com.ru:39674#z041uzf1"));
    }

    #[test]
    fn test_mask_pem_private_key() {
        let text = "Loaded key: -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY----- successfully";
        let masked = mask_secrets(text);
        assert!(!masked.contains("MIIEowIBAAKCAQEA"));
        assert!(masked.contains("[MASKED-PRIVATE-KEY]"));
    }

    #[test]
    fn test_mask_ssh_uri_and_passphrase() {
        let uri = "Connecting to ssh://root:MySuperSecretPwd@185.227.174.2:22#Home";
        let masked_uri = mask_secrets(uri);
        assert!(!masked_uri.contains("MySuperSecretPwd"));
        assert!(masked_uri.contains("ssh://root:******@185.227.174.2:22#Home"));

        let json = r#"{"type": "ssh", "private_key_passphrase": "KeyPass123"}"#;
        let masked_json = mask_secrets(json);
        assert!(!masked_json.contains("KeyPass123"));
        assert!(masked_json.contains("******"));
    }

    #[test]
    fn test_mask_vless_encryption_and_xray_public_key() {
        let uri = "vless://user@185.93.33.33:554?encryption=mlkem768x25519plus.random.0rtt.SECRETKEY123&security=none#Gemini";
        let masked_uri = mask_secrets(uri);
        assert!(!masked_uri.contains("SECRETKEY123"));
        assert!(masked_uri.contains("encryption=[MASKED-KEY]"));

        let xray_json = r#"{"encryption": "mlkem768x25519plus.random.0rtt.SECRETKEY123", "publicKey": "SuperPublicKeyValue123"}"#;
        let masked_json = mask_secrets(xray_json);
        assert!(!masked_json.contains("SECRETKEY123"));
        assert!(!masked_json.contains("SuperPublicKeyValue123"));
        assert!(masked_json.contains(r#""encryption": "[MASKED-KEY]""#));
        assert!(masked_json.contains(r#""publicKey": "[MASKED-KEY]""#));

        // Plain "none" encryption is not a secret and should remain readable
        let plain_json = r#"{"encryption": "none"}"#;
        assert_eq!(mask_secrets(plain_json), plain_json);
    }
}
