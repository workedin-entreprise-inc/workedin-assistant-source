// Windows-security finding rules. Facts in → finding out. No OS access here.
// Each rule owns a STABLE code; severity lives only here (no advice). Inputs that
// are None/Unknown/Unsupported simply yield no finding (an honest non-result —
// e.g. a Home edition isn't faulted for lacking BitLocker).

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::facts::{BitlockerState, Tri};
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(FirewallDisabled));
    v.push(Box::new(DefenderRealtimeOff));
    v.push(Box::new(DefenderSignaturesStale));
    v.push(Box::new(UacDisabled));
    v.push(Box::new(SmartScreenOff));
    v.push(Box::new(SecureBootOff));
    v.push(Box::new(BitlockerOff));
    v.push(Box::new(TamperProtectionOff));
    v.push(Box::new(WeakUacPrompt));
    v.push(Box::new(Smb1Enabled));
    v.push(Box::new(LlmnrEnabled));
    v.push(Box::new(AutoRunNotDisabled));
}

const SIG_STALE_DAYS: u32 = 7;

/// FW-001 — Windows Firewall disabled on one or more profiles.
pub struct FirewallDisabled;
impl FindingRule for FirewallDisabled {
    fn code(&self) -> &'static str { "FW-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let sec = a.security.as_ref()?;
        // A third-party firewall covering the role suppresses the Windows-Firewall finding (WP-57).
        if sec.has_active_firewall_product() { return None; }
        let fw = &sec.firewall;
        let mut off = Vec::new();
        if fw.domain == Some(false) { off.push("Domain"); }
        if fw.private == Some(false) { off.push("Private"); }
        if fw.public == Some(false) { off.push("Public"); }
        if off.is_empty() { return None; }
        Some(
            Finding::new(
                self.code(), self.version(), Category::Security, Severity::High,
                "Windows Firewall is disabled",
                format!("Firewall is off on: {}.", off.join(", ")),
            )
            // Profile keys (domain/private/public), named in the reader's language.
            .with_param("profiles", off.iter().map(|p| p.to_lowercase()).collect::<Vec<_>>()),
        )
    }
}

/// AV-001 — Microsoft Defender real-time protection is off.
pub struct DefenderRealtimeOff;
impl FindingRule for DefenderRealtimeOff {
    fn code(&self) -> &'static str { "AV-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let sec = a.security.as_ref()?;
        // A third-party AV covering the role (e.g. ESET active while Defender is
        // passive) means antivirus is ON — never report it off (WP-57).
        if sec.has_active_third_party_av() { return None; }
        match sec.defender_realtime {
            Tri::Off => Some(
                Finding::new(
                    self.code(), self.version(), Category::Security, Severity::Critical,
                    "Real-time malware protection is off",
                    "Microsoft Defender real-time protection is disabled.".to_string(),
                ),
            ),
            _ => None,
        }
    }
}

/// AV-002 — Defender signatures are stale.
pub struct DefenderSignaturesStale;
impl FindingRule for DefenderSignaturesStale {
    fn code(&self) -> &'static str { "AV-002" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let sec = a.security.as_ref()?;
        // When a third-party AV is the active product, judge ITS definitions, not
        // Defender's (WP-57). Current → no finding; unknown freshness (e.g. the
        // Server service-detection path) → raise nothing; stale → a real finding.
        if let Some(p) = sec.active_third_party_av() {
            return match p.up_to_date {
                Some(true) | None => None,
                Some(false) => Some(Finding::new(
                    self.code(), self.version(), Category::Security, Severity::Medium,
                    "Malware definitions are out of date",
                    format!("{} definitions are out of date.", p.name),
                )
                .with_param("variant", "product")
                .with_param("product", p.name.clone())),
            };
        }
        // Defender is the active AV.
        let days = sec.defender_signature_age_days?;
        if days < SIG_STALE_DAYS { return None; }
        Some(Finding::new(
            self.code(), self.version(), Category::Security, Severity::Medium,
            "Malware definitions are out of date",
            format!("Defender signatures are {days} days old."),
        )
        .with_param("variant", "defender")
        .with_param("days", days))
    }
}

/// UAC-001 — User Account Control is disabled.
pub struct UacDisabled;
impl FindingRule for UacDisabled {
    fn code(&self) -> &'static str { "UAC-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        match a.security.as_ref()?.uac_enabled {
            Tri::Off => Some(
                Finding::new(
                    self.code(), self.version(), Category::Security, Severity::High,
                    "User Account Control is disabled",
                    "UAC is turned off, so software can gain administrative rights without prompting.".to_string(),
                ),
            ),
            _ => None,
        }
    }
}

/// SS-001 — SmartScreen is off.
pub struct SmartScreenOff;
impl FindingRule for SmartScreenOff {
    fn code(&self) -> &'static str { "SS-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        match a.security.as_ref()?.smartscreen {
            Tri::Off => Some(
                Finding::new(
                    self.code(), self.version(), Category::Security, Severity::Medium,
                    "SmartScreen is disabled",
                    "Windows SmartScreen reputation checks are turned off.".to_string(),
                ),
            ),
            _ => None,
        }
    }
}

/// SB-001 — Secure Boot is off.
pub struct SecureBootOff;
impl FindingRule for SecureBootOff {
    fn code(&self) -> &'static str { "SB-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        match a.security.as_ref()?.secure_boot {
            Tri::Off => Some(
                Finding::new(
                    self.code(), self.version(), Category::Security, Severity::Low,
                    "Secure Boot is disabled",
                    "Secure Boot is not enforcing signed boot components.".to_string(),
                ),
            ),
            _ => None,
        }
    }
}

/// ENC-001 — BitLocker off on the system volume.
pub struct BitlockerOff;
impl FindingRule for BitlockerOff {
    fn code(&self) -> &'static str { "ENC-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        match a.security.as_ref()?.bitlocker_system_volume {
            BitlockerState::Off => Some(
                Finding::new(
                    self.code(), self.version(), Category::Security, Severity::High,
                    "Disk encryption is off",
                    "BitLocker is not protecting the system volume.".to_string(),
                ),
            ),
            // Unknown / Unsupported (e.g. Home edition) → no finding.
            _ => None,
        }
    }
}

/// AV-003 — Defender tamper protection is off.
pub struct TamperProtectionOff;
impl FindingRule for TamperProtectionOff {
    fn code(&self) -> &'static str { "AV-003" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let sec = a.security.as_ref()?;
        // Defender tamper protection is moot when a third-party AV is active (WP-57).
        if sec.has_active_third_party_av() { return None; }
        match sec.tamper_protection {
            Tri::Off => Some(Finding::new(
                self.code(), self.version(), Category::Security, Severity::Medium,
                "Tamper protection is off",
                "Microsoft Defender tamper protection is disabled, so its settings can be changed by other software.".to_string(),
            )),
            _ => None,
        }
    }
}

/// UAC-002 — administrators are elevated without any consent prompt.
pub struct WeakUacPrompt;
impl FindingRule for WeakUacPrompt {
    fn code(&self) -> &'static str { "UAC-002" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        if a.security.as_ref()?.uac_admin_consent? == 0 {
            Some(Finding::new(
                self.code(), self.version(), Category::Security, Severity::Medium,
                "Administrators are elevated without prompting",
                "UAC is set to elevate administrators silently (no consent prompt).".to_string(),
            ))
        } else {
            None
        }
    }
}

/// SMB-001 — the legacy SMBv1 protocol is enabled.
pub struct Smb1Enabled;
impl FindingRule for Smb1Enabled {
    fn code(&self) -> &'static str { "SMB-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        match a.security.as_ref()?.smb1_enabled {
            Tri::On => Some(Finding::new(
                self.code(), self.version(), Category::Security, Severity::High,
                "Legacy SMBv1 protocol is enabled",
                "The deprecated SMBv1 file-sharing protocol is enabled on this device.".to_string(),
            )),
            _ => None,
        }
    }
}

/// LLMNR-001 — LLMNR is enabled.
pub struct LlmnrEnabled;
impl FindingRule for LlmnrEnabled {
    fn code(&self) -> &'static str { "LLMNR-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        match a.security.as_ref()?.llmnr_enabled {
            Tri::On => Some(Finding::new(
                self.code(), self.version(), Category::Security, Severity::Low,
                "LLMNR is enabled",
                "Link-Local Multicast Name Resolution is enabled.".to_string(),
            )),
            _ => None,
        }
    }
}

/// AR-001 — AutoRun/AutoPlay is not fully disabled.
pub struct AutoRunNotDisabled;
impl FindingRule for AutoRunNotDisabled {
    fn code(&self) -> &'static str { "AR-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        match a.security.as_ref()?.autorun_enabled {
            Tri::On => Some(Finding::new(
                self.code(), self.version(), Category::Security, Severity::Low,
                "AutoRun is not fully disabled",
                "AutoRun/AutoPlay is not disabled for all drive types.".to_string(),
            )),
            _ => None,
        }
    }
}
