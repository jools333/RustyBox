use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunPrerequisites {
    pub is_supported: bool,
    pub has_driver: bool,
    pub is_elevated: bool,
    pub details: Vec<String>,
}

#[derive(Clone, Default)]
pub struct TunManager;

impl TunManager {
    pub fn new() -> Self {
        Self
    }

    pub fn check_prerequisites(&self, singbox_binary_path: Option<&Path>) -> TunPrerequisites {
        let mut details = Vec::new();
        let has_driver: bool;
        #[allow(unused_mut)]
        let mut is_elevated = check_elevation();

        #[cfg(not(target_os = "windows"))]
        {
            let _ = singbox_binary_path;
        }

        #[cfg(target_os = "windows")]
        {
            // On Windows, wintun.dll is required next to sing-box or in System32
            let mut driver_found = false;
            if let Some(bin_path) = singbox_binary_path {
                if let Some(parent) = bin_path.parent() {
                    let wintun = parent.join("wintun.dll");
                    if wintun.exists() {
                        driver_found = true;
                        details.push(format!("Found wintun.dll at {}", wintun.display()));
                    }
                }
            }

            if !driver_found {
                if let Ok(current_exe) = std::env::current_exe() {
                    if let Some(parent) = current_exe.parent() {
                        let candidates = [
                            parent.join("wintun.dll"),
                            parent.join("bin").join("wintun.dll"),
                            parent.join("resources").join("wintun.dll"),
                            parent.join("resources").join("bin").join("wintun.dll"),
                            parent.join("_up_").join("bin").join("wintun.dll"),
                            parent.join("_up_").join("wintun.dll"),
                        ];
                        for candidate in candidates {
                            if candidate.exists() {
                                driver_found = true;
                                details
                                    .push(format!("Found wintun.dll at {}", candidate.display()));
                                break;
                            }
                        }
                    }
                }
            }

            if !driver_found {
                // Check current working dir and ./bin
                if Path::new("wintun.dll").exists() {
                    driver_found = true;
                    details.push("Found wintun.dll in current directory".to_string());
                } else if Path::new("bin/wintun.dll").exists() {
                    driver_found = true;
                    details.push("Found wintun.dll in bin directory".to_string());
                } else if Path::new("C:\\Windows\\System32\\wintun.dll").exists() {
                    driver_found = true;
                    details.push("Found wintun.dll in System32".to_string());
                }
            }

            has_driver = driver_found;
            if !driver_found {
                details.push(
                    "wintun.dll not found. Please place wintun.dll alongside sing-box.exe"
                        .to_string(),
                );
            }

            if !is_elevated {
                details.push(
                    "Administrator privileges are recommended/required for TUN mode on Windows."
                        .to_string(),
                );
            }
        }

        #[cfg(target_os = "linux")]
        {
            let tun_dev = Path::new("/dev/net/tun");
            if tun_dev.exists() {
                has_driver = true;
                details.push("Found /dev/net/tun device".to_string());
            } else {
                has_driver = false;
                details.push("/dev/net/tun device not found. Ensure tun kernel module is loaded: modprobe tun".to_string());
            }

            if !is_elevated {
                if let Some(bin_path) = singbox_binary_path {
                    if check_binary_cap_net_admin(bin_path) {
                        is_elevated = true;
                        details.push(format!(
                            "sing-box binary has CAP_NET_ADMIN capability: {}",
                            bin_path.display()
                        ));
                    }
                } else {
                    let candidates = [
                        Path::new("/usr/lib/RustyBox/bin/sing-box"),
                        Path::new("/usr/lib/rustybox/bin/sing-box"),
                    ];
                    for candidate in candidates {
                        if candidate.exists() && check_binary_cap_net_admin(candidate) {
                            is_elevated = true;
                            details.push(format!(
                                "Found sing-box with CAP_NET_ADMIN capability: {}",
                                candidate.display()
                            ));
                            break;
                        }
                    }
                }
            }

            if is_elevated {
                details.push(
                    "Elevation check passed (root or CAP_NET_ADMIN capability detected)."
                        .to_string(),
                );
            } else {
                details.push("Root privileges or CAP_NET_ADMIN capability required for TUN network operations.".to_string());
            }
        }

        #[cfg(target_os = "macos")]
        {
            has_driver = true;
            details.push("Built-in macOS utun kernel driver available.".to_string());
            if is_elevated {
                details.push("Elevation check passed (root privileges detected).".to_string());
            } else {
                details.push(
                    "Administrator (root) privileges required for TUN network operations on macOS."
                        .to_string(),
                );
            }
        }

        #[cfg(target_os = "android")]
        {
            // Android uses VpnService (user-consented OS dialog), no root/elevation needed
            has_driver = true;
            details.push("Android VpnService available.".to_string());
        }

        #[cfg(not(any(
            target_os = "windows",
            target_os = "linux",
            target_os = "macos",
            target_os = "android"
        )))]
        {
            has_driver = false;
            details.push("Operating system is not Windows, Linux, or macOS".to_string());
        }

        TunPrerequisites {
            is_supported: cfg!(any(
                target_os = "windows",
                target_os = "linux",
                target_os = "macos",
                target_os = "android"
            )),
            has_driver,
            is_elevated,
            details,
        }
    }

    /// Resolves the TUN interface name for sing-box.
    ///
    /// On macOS (Darwin), kernel `utun` interfaces must be named `utun[0-9]+` or omitted
    /// so the kernel auto-assigns an available slot. Non-utun names (such as `rustybox-tun`)
    /// are omitted on macOS to avoid `invalid utun interface name` failures.
    pub fn resolve_tun_interface_name(interface_name: &str, is_macos: bool) -> Option<String> {
        let trimmed = interface_name.trim();
        if trimmed.is_empty() {
            return None;
        }
        if is_macos {
            if let Some(suffix) = trimmed.strip_prefix("utun") {
                if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
                    return Some(trimmed.to_string());
                }
            }
            return None;
        }
        Some(trimmed.to_string())
    }

    /// Generates sing-box JSON inbound block for TUN.
    ///
    /// `route_exclude_address` must contain the VPN server IPs (CIDR form).
    /// With `auto_route`/`strict_route` the TUN becomes the default route; without
    /// this exclusion sing-box's own outbound connection to the server is routed
    /// back into its own TUN and times out.
    pub fn generate_tun_inbound(
        &self,
        interface_name: &str,
        mtu: u32,
        route_exclude_address: &[String],
    ) -> serde_json::Value {
        let effective_mtu = if mtu == 0 { 1500 } else { mtu };
        let stack = if cfg!(target_os = "android") {
            "gvisor"
        } else {
            "mixed"
        };
        let mut inbound = serde_json::json!({
            "type": "tun",
            "tag": "tun-in",
            "mtu": effective_mtu,
            "address": [
                "172.19.0.1/30",
                "fdfe:dcba:9876::1/126"
            ],
            "auto_route": true,
            "strict_route": true,
            "stack": stack
        });
        if !route_exclude_address.is_empty() {
            inbound["route_exclude_address"] = serde_json::json!(route_exclude_address);
        }
        if let Some(name) =
            Self::resolve_tun_interface_name(interface_name, cfg!(target_os = "macos"))
        {
            inbound["interface_name"] = serde_json::json!(name);
        }
        inbound
    }

    /// Removes any orphaned or disconnected Wintun / sing-tun network adapters
    /// and conflicting IP addresses left over from an abrupt termination or crash.
    pub fn cleanup_stale_adapter(&self, interface_name: &str) {
        let _ = interface_name;
        #[cfg(target_os = "linux")]
        {
            // Remove an orphaned TUN left by a previous crash, together with its
            // systemd-resolved per-link DNS (~.) and policy-routing rules/table.
            let _ = std::process::Command::new("resolvectl")
                .args(["revert", interface_name])
                .output();

            let iface_exists = std::process::Command::new("ip")
                .args(["link", "show", interface_name])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if iface_exists {
                let _ = std::process::Command::new("ip")
                    .args(["link", "delete", interface_name])
                    .output();
            }

            for priority in ["9000", "9001", "9002", "9003"] {
                for _ in 0..4 {
                    let removed = std::process::Command::new("ip")
                        .args(["rule", "del", "priority", priority])
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    if !removed {
                        break;
                    }
                }
            }
            let _ = std::process::Command::new("ip")
                .args(["route", "flush", "table", "2022"])
                .output();
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;

            // 1. Remove conflicting IP address 172.19.0.1 if bound to our leftover adapter
            let _ = std::process::Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &format!(
                        "Get-NetIPAddress -IPAddress 172.19.0.1 -ErrorAction SilentlyContinue | Where-Object {{ $_.InterfaceAlias -eq '{}' }} | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue",
                        interface_name
                    ),
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status();

            // 2. Scan pnputil for sing-tun / Wintun devices and remove stale instances.
            // When sing-box is not actively connected, any sing-tun adapter is orphaned.
            if let Ok(output) = std::process::Command::new("pnputil")
                .args(["/enum-devices", "/class", "Net"])
                .stdin(std::process::Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let mut stale_instances = parse_singbox_wintun_instances(&stdout);
                if stale_instances.is_empty() {
                    stale_instances = parse_disconnected_wintun_instances(&stdout);
                }
                let removed_any = !stale_instances.is_empty();
                for instance in &stale_instances {
                    let _ = std::process::Command::new("pnputil")
                        .args(["/remove-device", instance])
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .creation_flags(CREATE_NO_WINDOW)
                        .status();
                }
                // If any device was removed, wait until Windows PnP manager confirms removal (up to 2.5s)
                if removed_any {
                    let deadline =
                        std::time::Instant::now() + std::time::Duration::from_millis(2500);
                    while std::time::Instant::now() < deadline {
                        let mut still_present = false;
                        for inst in &stale_instances {
                            if let Ok(check) = std::process::Command::new("pnputil")
                                .args(["/enum-devices", "/instanceid", inst])
                                .stdin(std::process::Stdio::null())
                                .creation_flags(CREATE_NO_WINDOW)
                                .output()
                            {
                                let out_str = String::from_utf8_lossy(&check.stdout);
                                if out_str.contains(inst) {
                                    still_present = true;
                                    break;
                                }
                            }
                        }
                        if !still_present {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(150));
                    }
                }
            }
        }
    }
}

/// Parses the output of `pnputil /enum-devices /class Net` to find instance IDs
/// of sing-tun Wintun devices (specifically sing-box's TUN adapter).
pub fn parse_singbox_wintun_instances(pnputil_output: &str) -> Vec<String> {
    let mut instances = Vec::new();
    let mut current_instance: Option<String> = None;
    let mut is_sing_tun = false;

    for line in pnputil_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if let Some(id) = current_instance.take() {
                if is_sing_tun {
                    instances.push(id);
                }
            }
            current_instance = None;
            is_sing_tun = false;
            continue;
        }

        let lower = trimmed.to_lowercase();
        if let Some(idx) = trimmed.find(r"SWD\Wintun\") {
            let id = trimmed[idx..].trim().to_string();
            current_instance = Some(id);
        } else if lower.contains("sing-tun") {
            is_sing_tun = true;
        }
    }

    if let Some(id) = current_instance {
        if is_sing_tun {
            instances.push(id);
        }
    }

    instances
}

/// Parses the output of `pnputil /enum-devices /class Net` to find instance IDs
/// of all Wintun / sing-tun devices so they can be cleaned up before a new connection.
pub fn parse_all_wintun_instances(pnputil_output: &str) -> Vec<String> {
    let mut instances = Vec::new();
    let mut current_instance: Option<String> = None;
    let mut is_wintun = false;

    for line in pnputil_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if let Some(id) = current_instance.take() {
                if is_wintun {
                    instances.push(id);
                }
            }
            current_instance = None;
            is_wintun = false;
            continue;
        }

        let lower = trimmed.to_lowercase();
        if let Some(idx) = trimmed.find(r"SWD\Wintun\") {
            let id = trimmed[idx..].trim().to_string();
            current_instance = Some(id);
            is_wintun = true;
        } else if lower.contains("sing-tun") || lower.contains("wintun") {
            is_wintun = true;
        }
    }

    if let Some(id) = current_instance {
        if is_wintun {
            instances.push(id);
        }
    }

    instances
}

/// Parses the output of `pnputil /enum-devices /class Net` to find instance IDs
/// of disconnected or stale Wintun/sing-tun devices.
pub fn parse_disconnected_wintun_instances(pnputil_output: &str) -> Vec<String> {
    let mut instances = Vec::new();
    let mut current_instance: Option<String> = None;
    let mut is_wintun = false;
    let mut is_disconnected = false;

    for line in pnputil_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if let Some(id) = current_instance.take() {
                if is_wintun && is_disconnected {
                    instances.push(id);
                }
            }
            current_instance = None;
            is_wintun = false;
            is_disconnected = false;
            continue;
        }

        let lower = trimmed.to_lowercase();
        // Check for instance ID line (contains SWD\Wintun\)
        if let Some(idx) = trimmed.find(r"SWD\Wintun\") {
            let id = trimmed[idx..].trim().to_string();
            current_instance = Some(id);
            is_wintun = true;
        } else if lower.contains("sing-tun") || lower.contains("wintun") {
            is_wintun = true;
        }

        // Status line: "Disconnected", "Отключено", or error
        if lower.contains("отключено")
            || lower.contains("disconnected")
            || lower.contains("disabled")
            || lower.contains("не работает")
            || lower.contains("error")
        {
            is_disconnected = true;
        }
    }

    if let Some(id) = current_instance {
        if is_wintun && is_disconnected {
            instances.push(id);
        }
    }

    instances
}

pub fn check_elevation() -> bool {
    #[cfg(target_os = "windows")]
    {
        extern "system" {
            fn GetCurrentProcess() -> isize;
            fn OpenProcessToken(
                process: isize,
                desired_access: u32,
                token_handle: *mut isize,
            ) -> i32;
            fn GetTokenInformation(
                token_handle: isize,
                token_information_class: u32,
                token_information: *mut std::ffi::c_void,
                token_information_length: u32,
                return_length: *mut u32,
            ) -> i32;
            fn CloseHandle(handle: isize) -> i32;
        }

        #[repr(C)]
        struct TokenElevation {
            token_is_elevated: u32,
        }

        unsafe {
            let mut token: isize = 0;
            // TOKEN_QUERY = 0x0008
            if OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) != 0 {
                let mut elevation = TokenElevation {
                    token_is_elevated: 0,
                };
                let mut ret_len = 0;
                // TokenElevation = 20
                let res = GetTokenInformation(
                    token,
                    20,
                    &mut elevation as *mut _ as *mut std::ffi::c_void,
                    std::mem::size_of::<TokenElevation>() as u32,
                    &mut ret_len,
                );
                CloseHandle(token);
                res != 0 && elevation.token_is_elevated != 0
            } else {
                false
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        // On Linux, EUID == 0 means root, or current process has CAP_NET_ADMIN
        libc_or_zero() == 0 || current_process_has_cap_net_admin()
    }

    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn geteuid() -> u32;
        }
        unsafe { geteuid() == 0 }
    }

    #[cfg(target_os = "android")]
    {
        // Android uses VpnService (user-consented OS dialog), no root/elevation needed
        true
    }

    #[cfg(not(any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    )))]
    {
        false
    }
}

#[cfg(target_os = "linux")]
fn libc_or_zero() -> u32 {
    // Check EUID using std or libc
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(1)
}

#[cfg(target_os = "linux")]
fn current_process_has_cap_net_admin() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(stripped) = line.strip_prefix("CapEff:\t") {
                if let Ok(val) = u64::from_str_radix(stripped.trim(), 16) {
                    if (val & (1 << 12)) != 0 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[cfg(target_os = "linux")]
pub fn check_binary_cap_net_admin(binary_path: &Path) -> bool {
    // 1. Try running getcap tool
    let getcap_candidates = ["getcap", "/usr/sbin/getcap", "/sbin/getcap"];
    for getcap in &getcap_candidates {
        if let Ok(output) = std::process::Command::new(getcap).arg(binary_path).output() {
            if output.status.success() {
                let out = String::from_utf8_lossy(&output.stdout);
                if out.contains("cap_net_admin") {
                    return true;
                }
            }
        }
    }

    // 2. Direct xattr fallback: inspect security.capability via libc getxattr
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    extern "C" {
        fn getxattr(
            path: *const std::os::raw::c_char,
            name: *const std::os::raw::c_char,
            value: *mut std::os::raw::c_void,
            size: usize,
        ) -> isize;
    }

    if let Ok(c_path) = CString::new(binary_path.as_os_str().as_bytes()) {
        if let Ok(attr) = CString::new("security.capability") {
            let mut buf = [0u8; 64];
            let res = unsafe {
                getxattr(
                    c_path.as_ptr(),
                    attr.as_ptr(),
                    buf.as_mut_ptr() as *mut _,
                    buf.len(),
                )
            };
            if res >= 8 {
                // Byte 4..8 contains permitted capability bitmask.
                // CAP_NET_ADMIN is capability bit 12 (1 << 12 = 0x1000).
                let permitted = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                if (permitted & (1 << 12)) != 0 {
                    return true;
                }
            }
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_tun_inbound() {
        let mgr = TunManager::new();
        let inbound = mgr.generate_tun_inbound("rustybox-tun", 1500, &[]);
        assert_eq!(inbound["type"], "tun");
        #[cfg(not(target_os = "macos"))]
        assert_eq!(inbound["interface_name"], "rustybox-tun");
        #[cfg(target_os = "macos")]
        assert!(inbound.get("interface_name").is_none());
        assert_eq!(inbound["mtu"], 1500);
        assert_eq!(inbound["auto_route"], true);
        assert_eq!(inbound["strict_route"], true);
        assert_eq!(inbound["stack"], "mixed");
        assert!(inbound["address"].is_array());
        assert!(inbound.get("route_exclude_address").is_none());

        // Zero MTU falls back to 1500
        let inbound_default = mgr.generate_tun_inbound("rustybox-tun", 0, &[]);
        assert_eq!(inbound_default["mtu"], 1500);

        // Custom MTU
        let inbound_custom = mgr.generate_tun_inbound("rustybox-tun", 1420, &[]);
        assert_eq!(inbound_custom["mtu"], 1420);

        // Server addresses are excluded from the TUN route
        let inbound_excluded = mgr.generate_tun_inbound(
            "rustybox-tun",
            1500,
            &["1.2.3.4/32".to_string(), "2001:db8::1/128".to_string()],
        );
        assert_eq!(
            inbound_excluded["route_exclude_address"],
            serde_json::json!(["1.2.3.4/32", "2001:db8::1/128"])
        );
    }

    #[test]
    fn test_resolve_tun_interface_name() {
        // Windows / Linux
        assert_eq!(
            TunManager::resolve_tun_interface_name("rustybox-tun", false),
            Some("rustybox-tun".to_string())
        );
        assert_eq!(TunManager::resolve_tun_interface_name("  ", false), None);

        // macOS
        assert_eq!(
            TunManager::resolve_tun_interface_name("rustybox-tun", true),
            None
        );
        assert_eq!(TunManager::resolve_tun_interface_name("", true), None);
        assert_eq!(TunManager::resolve_tun_interface_name("utun", true), None);
        assert_eq!(
            TunManager::resolve_tun_interface_name("utun9", true),
            Some("utun9".to_string())
        );
        assert_eq!(
            TunManager::resolve_tun_interface_name("utun12", true),
            Some("utun12".to_string())
        );
    }

    #[test]
    fn test_parse_disconnected_wintun_instances() {
        let sample = r#"
Instance ID:                SWD\Wintun\{5AB05583-B50F-8579-BBD8-7243AE1FBEF5}
Device Description:         sing-tun Tunnel
Class Name:                 Net
Status:                     Отключено

Instance ID:                SWD\Wintun\{1BF0EB02-8C39-B209-F8B5-8B00F51DB18B}
Device Description:         sing-tun Tunnel
Class Name:                 Net
Status:                     Работает

Instance ID:                ROOT\NET\0000
Device Description:         Other Adapter
Class Name:                 Net
Status:                     Disconnected
"#;
        let stale = parse_disconnected_wintun_instances(sample);
        assert_eq!(stale.len(), 1);
        assert_eq!(
            stale[0],
            r"SWD\Wintun\{5AB05583-B50F-8579-BBD8-7243AE1FBEF5}"
        );
    }

    #[test]
    fn test_parse_all_wintun_instances() {
        let sample = r#"
Instance ID:                SWD\Wintun\{5AB05583-B50F-8579-BBD8-7243AE1FBEF5}
Device Description:         sing-tun Tunnel
Class Name:                 Net
Status:                     Отключено

Instance ID:                SWD\Wintun\{1BF0EB02-8C39-B209-F8B5-8B00F51DB18B}
Device Description:         sing-tun Tunnel
Class Name:                 Net
Status:                     Работает

Instance ID:                ROOT\NET\0000
Device Description:         Other Adapter
Class Name:                 Net
Status:                     Disconnected
"#;
        let all = parse_all_wintun_instances(sample);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0], r"SWD\Wintun\{5AB05583-B50F-8579-BBD8-7243AE1FBEF5}");
        assert_eq!(all[1], r"SWD\Wintun\{1BF0EB02-8C39-B209-F8B5-8B00F51DB18B}");
    }

    #[test]
    fn test_parse_singbox_wintun_instances() {
        let sample = r#"
Instance ID:                SWD\Wintun\{5AB05583-B50F-8579-BBD8-7243AE1FBEF5}
Device Description:         sing-tun Tunnel
Class Name:                 Net
Status:                     Started

Instance ID:                SWD\Wintun\{1BF0EB02-8C39-B209-F8B5-8B00F51DB18B}
Device Description:         sing-tun Tunnel
Class Name:                 Net
Status:                     Started

Instance ID:                SWD\Wintun\{99999999-9999-9999-9999-999999999999}
Device Description:         WireGuard Tunnel
Class Name:                 Net
Status:                     Started
"#;
        let sing_tun = parse_singbox_wintun_instances(sample);
        assert_eq!(sing_tun.len(), 2);
        assert_eq!(
            sing_tun[0],
            r"SWD\Wintun\{5AB05583-B50F-8579-BBD8-7243AE1FBEF5}"
        );
        assert_eq!(
            sing_tun[1],
            r"SWD\Wintun\{1BF0EB02-8C39-B209-F8B5-8B00F51DB18B}"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_linux_capabilities_prerequisites() {
        let mgr = TunManager::new();
        let target = Path::new("/usr/lib/RustyBox/bin/sing-box");
        if target.exists() {
            let has_cap = check_binary_cap_net_admin(target);
            assert!(
                has_cap,
                "Installed /usr/lib/RustyBox/bin/sing-box should have CAP_NET_ADMIN"
            );
            let prereqs = mgr.check_prerequisites(Some(target));
            assert!(
                prereqs.is_elevated,
                "Prerequisites must report is_elevated=true when binary has capability"
            );
        }
    }
}
