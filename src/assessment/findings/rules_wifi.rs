// Wi-Fi finding rules (WP-60). A weakly-secured wireless connection (open, WEP,
// WPA1, or any TKIP cipher) is a real exposure; a wired device or a WPA2/WPA3-AES
// network raises nothing.

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::facts::WifiSecurity;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(WeakWifiSecurity));
}

/// WIFI-001 — the current wireless network uses weak or no encryption.
pub struct WeakWifiSecurity;
impl FindingRule for WeakWifiSecurity {
    fn code(&self) -> &'static str { "WIFI-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let wifi = a.wifi.as_ref()?;
        // Wired / not connected → not applicable (never "insecure"). A WPA2/WPA3
        // network with an AES cipher is fine; Unknown raises nothing.
        if !wifi.is_weak() {
            return None;
        }
        let (variant, how) = match wifi.security {
            Some(WifiSecurity::Open) => ("open", "has no encryption (open network)"),
            Some(WifiSecurity::Wep) => ("wep", "uses WEP, which is broken"),
            Some(WifiSecurity::Wpa) => ("wpa", "uses the deprecated WPA (TKIP)"),
            // WPA2/WPA3 reached here only via a TKIP cipher.
            _ => ("tkip", "uses the weak TKIP cipher"),
        };
        // The SSID is intentionally not included — a network name can identify a
        // person or place, and this finding travels to the platform/annex.
        Some(Finding::new(
            self.code(), self.version(), Category::Network, Severity::Medium,
            "Wi-Fi network uses weak security",
            format!("The current Wi-Fi network {how}."),
        )
        .with_param("variant", variant))
    }
}
