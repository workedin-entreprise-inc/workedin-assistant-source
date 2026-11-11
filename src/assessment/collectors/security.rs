// Windows Security collector — firewall, Defender real-time, UAC, SmartScreen,
// Secure Boot, BitLocker (system volume). Facts only; severity is decided later
// by the findings rules. Mostly registry; BitLocker needs elevation (degrades to
// Partial otherwise). Phase 3 adds Defender signature age + tamper protection via
// WMI. WP-63: real-time protection and SMBv1 are read from what Windows reports
// (Get-MpComputerStatus, Get-SmbServerConfiguration), since their registry values
// are absent at the defaults.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;

pub struct SecurityCollector;

#[async_trait]
impl Collector for SecurityCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::Security,
            name: "Windows Security",
            category: Category::Security,
            version: 1,
            dependencies: &[],
            requires_elevation: false, // partial without elevation
            est_ms: 900, // registry + up to 3 sequential PowerShell processes (Defender/SMB, Security Center, Server service fallback)
            parallel_safe: true,
        }
    }

    async fn collect(&self, ctx: &CollectorContext) -> CollectorOutput {
        let elevated = ctx.elevated;
        tokio::task::spawn_blocking(move || collect_blocking(elevated))
            .await
            .unwrap_or_else(|_| CollectorOutput::Failed(CollectorError::unexpected("security collector task panicked")))
    }
}

#[cfg(windows)]
fn collect_blocking(elevated: bool) -> CollectorOutput {
    use crate::assessment::facts::{
        BitlockerState, FirewallProfiles, Tri, WindowsSecurityInformation,
    };
    use crate::assessment::platform::win;

    // Firewall, per profile (1 = enabled).
    let fw_base = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
    let read_fw = |sub: &str| win::reg_u32(&format!(r"{fw_base}\{sub}"), "EnableFirewall").map(|v| v == 1);
    let firewall = FirewallProfiles {
        domain: read_fw("DomainProfile"),
        private: read_fw("StandardProfile"),
        public: read_fw("PublicProfile"),
    };

    // Defender state as Windows reports it (Get-MpComputerStatus), plus SMBv1 from
    // Get-SmbServerConfiguration, in one PowerShell call (WP-63).
    let ps = powershell_status();

    // Defender real-time. Get-MpComputerStatus is authoritative: the
    // DisableRealtimeMonitoring registry value is only written when the setting is
    // changed from its default (on), so on a normal PC it's absent (WP-63). The
    // registry stays as a fallback when Defender can't be queried.
    let defender_realtime = match ps.realtime {
        Tri::Unknown => tri_from_disable(
            win::reg_u32(
                r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
                "DisableRealtimeMonitoring",
            )
            .or_else(|| {
                win::reg_u32(
                    r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
                    "DisableRealtimeMonitoring",
                )
            }),
        ),
        known => known,
    };

    // UAC (EnableLUA: 1 = on).
    let uac_enabled = tri_from_enable(win::reg_u32(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    ));

    // SmartScreen ("Off"/"Warn"/"RequireAdmin"), policy fallback.
    let smartscreen = match win::reg_string(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
        "SmartScreenEnabled",
    )
    .as_deref()
    {
        Some("Off") => Tri::Off,
        Some(_) => Tri::On,
        None => match win::reg_u32(r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen") {
            Some(0) => Tri::Off,
            Some(_) => Tri::On,
            None => Tri::Unknown,
        },
    };

    // Secure Boot (UEFISecureBootEnabled: 1 = on).
    let secure_boot = tri_from_enable(win::reg_u32(
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    ));

    // Defender signature age (days) + tamper protection via Get-MpComputerStatus.
    let defender_signature_age_days = ps.signature_age_days;
    let tamper_protection = ps.tamper;

    // UAC admin consent prompt level (0 = elevate silently — weak).
    let uac_admin_consent = win::reg_u32(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "ConsentPromptBehaviorAdmin",
    );

    // SMBv1 server (SMB1: 0 = disabled, 1 = enabled). The value is absent on
    // Windows 10/11, where SMBv1 is off by default: then ask the SMB server itself
    // (Get-SmbServerConfiguration) rather than reporting unknown (WP-63).
    let smb1_enabled = match win::reg_u32(
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    ) {
        Some(0) => Tri::Off,
        Some(_) => Tri::On,
        None => ps.smb1,
    };

    // LLMNR (DNSClient EnableMulticast: 0 = disabled; unset = enabled by default).
    let llmnr_enabled = match win::reg_u32(
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "EnableMulticast",
    ) {
        Some(0) => Tri::Off,
        _ => Tri::On,
    };

    // AutoRun (NoDriveTypeAutoRun: 0xFF = disabled on all drives = hardened).
    let autorun_enabled = match win::reg_u32(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoDriveTypeAutoRun",
    ) {
        Some(0xFF) => Tri::Off,
        Some(_) => Tri::On,
        None => Tri::Unknown,
    };

    // BitLocker on the system volume — manage-bde needs elevation.
    let bitlocker_system_volume = if !elevated {
        BitlockerState::Unknown
    } else {
        match win::run("manage-bde", &["-status", "C:"]) {
            Some(s) => {
                let l = s.to_lowercase();
                if l.contains("protection on") {
                    BitlockerState::On
                } else if l.contains("protection off") || l.contains("fully decrypted") {
                    BitlockerState::Off
                } else if l.contains("not applicable") {
                    BitlockerState::Unsupported
                } else {
                    BitlockerState::Unknown
                }
            }
            None => BitlockerState::Unknown,
        }
    };

    // Third-party AV / firewall from Windows Security Center (service fallback on Server).
    let (antivirus_products, firewall_products) = security_center_products();

    let info = WindowsSecurityInformation {
        firewall,
        defender_realtime,
        defender_signature_age_days,
        tamper_protection,
        uac_enabled,
        uac_admin_consent,
        smartscreen,
        secure_boot,
        bitlocker_system_volume,
        smb1_enabled,
        llmnr_enabled,
        autorun_enabled,
        antivirus_products,
        firewall_products,
    };

    if elevated {
        CollectorOutput::Facts(CollectorFacts::Security(info))
    } else {
        CollectorOutput::Partial(
            CollectorFacts::Security(info),
            "Not elevated: BitLocker status unavailable".to_owned(),
        )
    }
}

/// Defender and SMB server state from one PowerShell call. Each query is wrapped
/// in try/catch so one failing (no Defender, no SMB server, access denied) leaves
/// only its own fields unknown.
#[cfg(windows)]
fn powershell_status() -> PsSecurityStatus {
    use crate::assessment::platform::win;
    let out = win::run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$s = try { Get-MpComputerStatus -ErrorAction Stop } catch { $null }; \
             $smb = try { (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { $null }; \
             [pscustomobject]@{ age = $s.AntivirusSignatureAge; tamper = $s.IsTamperProtected; \
             rtp = $s.RealTimeProtectionEnabled; smb1 = $smb } | ConvertTo-Json -Compress",
        ],
    );
    out.map(|j| parse_powershell_status(&j)).unwrap_or_default()
}

/// What the PowerShell status call reports. Unknown / None where it couldn't tell.
#[derive(Debug, PartialEq)]
pub struct PsSecurityStatus {
    pub signature_age_days: Option<u32>,
    pub tamper: crate::assessment::facts::Tri,
    pub realtime: crate::assessment::facts::Tri,
    pub smb1: crate::assessment::facts::Tri,
}

impl Default for PsSecurityStatus {
    /// Nothing known: what an absent or unreadable PowerShell answer means.
    fn default() -> Self {
        use crate::assessment::facts::Tri;
        Self { signature_age_days: None, tamper: Tri::Unknown, realtime: Tri::Unknown, smb1: Tri::Unknown }
    }
}

/// Parse `{age, tamper, rtp, smb1}` (ConvertTo-Json). Pure → unit-testable on any OS.
/// Missing or null fields stay unknown; unparseable output is all unknown.
pub fn parse_powershell_status(json: &str) -> PsSecurityStatus {
    use crate::assessment::facts::Tri;
    let tri = |v: &serde_json::Value| match v.as_bool() {
        Some(true) => Tri::On,
        Some(false) => Tri::Off,
        None => Tri::Unknown,
    };
    match serde_json::from_str::<serde_json::Value>(json.trim()) {
        Ok(v) => PsSecurityStatus {
            // `AntivirusSignatureAge` reports 65535 (0xFFFF) as a sentinel for
            // "unknown" — typically when Defender is passive behind a third-party
            // AV. Treat anything at or above it as unknown, never a real age, so a
            // finding can't claim "signatures are 65535 days old" (WP-57).
            signature_age_days: v["age"]
                .as_u64()
                .filter(|&a| a < 65535)
                .map(|a| a as u32),
            tamper: tri(&v["tamper"]),
            realtime: tri(&v["rtp"]),
            smb1: tri(&v["smb1"]),
        },
        Err(_) => PsSecurityStatus::default(),
    }
}

// --- WP-57: third-party antivirus / firewall via Security Center ------------

/// Decoded Security Center `productState` bitfield.
#[derive(Debug, PartialEq)]
pub struct ProductState {
    pub enabled: bool,
    pub up_to_date: bool,
}

/// Decode a Security Center `productState`. Byte 2 (bits 8..15) carries the
/// enabled flag (the 0x10 bit set = real-time on); byte 3 (bits 0..7) carries
/// signature freshness (the 0x10 bit set = out of date). Pure → unit-testable.
pub fn decode_product_state(state: u32) -> ProductState {
    ProductState {
        enabled: ((state >> 8) & 0x10) != 0,
        up_to_date: (state & 0x10) == 0,
    }
}

/// Parse the Security Center PowerShell output `{ av: [{name,state}], fw: [...] }`
/// into (antivirus, firewall) product lists. Pure → unit-testable on any OS.
/// Firewall products carry no freshness (`up_to_date = None`). Unreadable or
/// missing arrays yield empty lists (never a false "present").
pub fn parse_security_center(
    json: &str,
) -> (
    Vec<crate::assessment::facts::SecurityProduct>,
    Vec<crate::assessment::facts::SecurityProduct>,
) {
    use crate::assessment::facts::SecurityProduct;
    let v: serde_json::Value = match serde_json::from_str(json.trim()) {
        Ok(v) => v,
        Err(_) => return (Vec::new(), Vec::new()),
    };
    let list = |key: &str, is_firewall: bool| -> Vec<SecurityProduct> {
        v[key]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|p| {
                        let name = p["name"].as_str()?.trim().to_string();
                        if name.is_empty() {
                            return None;
                        }
                        let decoded = p["state"].as_u64().map(|s| decode_product_state(s as u32));
                        Some(SecurityProduct {
                            name,
                            enabled: decoded.as_ref().map(|d| d.enabled).unwrap_or(false),
                            up_to_date: if is_firewall {
                                None
                            } else {
                                decoded.map(|d| d.up_to_date)
                            },
                            instance_guid: p["guid"]
                                .as_str()
                                .map(|g| g.trim().to_string())
                                .filter(|g| !g.is_empty()),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    (list("av", false), list("fw", true))
}

/// Map a Windows service name to a known antivirus product — the Windows Server
/// fallback where Security Center (`root/SecurityCenter2`) does not exist.
/// Case-insensitive. Pure → unit-testable.
pub fn service_av_product(service_name: &str) -> Option<&'static str> {
    let s = service_name.trim().to_ascii_lowercase();
    match s.as_str() {
        "sentinelagent" => Some("SentinelOne"),
        "ekrn" => Some("ESET"),
        "bdservicehost" | "vsserv" => Some("Bitdefender"),
        "norton" | "nortonsecurity" => Some("Norton"),
        "csfalconservice" => Some("CrowdStrike Falcon"),
        "windefend" => Some("Microsoft Defender"),
        _ if s.starts_with("sophos") => Some("Sophos"),
        _ => None,
    }
}

/// Query Security Center for third-party AV + firewall products. On Windows Server
/// (no Security Center) the AV list comes from detecting known running services,
/// so the result is a product or empty — never a false "off".
#[cfg(windows)]
fn security_center_products() -> (
    Vec<crate::assessment::facts::SecurityProduct>,
    Vec<crate::assessment::facts::SecurityProduct>,
) {
    use crate::assessment::platform::win;
    // One PowerShell call; each class in try/catch so one missing class leaves the
    // other intact. @(...) forces arrays even for a single product.
    let out = win::run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$av = try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | \
                 ForEach-Object { [pscustomobject]@{ name = $_.displayName; state = $_.productState; guid = $_.instanceGuid } } } catch { @() }; \
             $fw = try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct -ErrorAction Stop | \
                 ForEach-Object { [pscustomobject]@{ name = $_.displayName; state = $_.productState; guid = $_.instanceGuid } } } catch { @() }; \
             [pscustomobject]@{ av = @($av); fw = @($fw) } | ConvertTo-Json -Depth 4 -Compress",
        ],
    );
    let (mut av, fw) = out.as_deref().map(parse_security_center).unwrap_or_default();
    // Server has no SecurityCenter2 → the AV list is empty → detect by service.
    if av.is_empty() {
        av = detect_av_by_service();
    }
    (av, fw)
}

/// Windows Server fallback: map running services to known AV products. Only
/// *running* services count as active; up-to-date state is unknown this way.
#[cfg(windows)]
fn detect_av_by_service() -> Vec<crate::assessment::facts::SecurityProduct> {
    use crate::assessment::facts::SecurityProduct;
    use crate::assessment::platform::win;
    let out = win::run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' } | \
             Select-Object -ExpandProperty Name",
        ],
    );
    let mut found: Vec<SecurityProduct> = Vec::new();
    for line in out.unwrap_or_default().lines() {
        if let Some(product) = service_av_product(line) {
            if !found.iter().any(|p| p.name == product) {
                found.push(SecurityProduct {
                    name: product.to_string(),
                    enabled: true,
                    up_to_date: None,
                    instance_guid: None,
                });
            }
        }
    }
    found
}

#[cfg(windows)]
fn tri_from_disable(v: Option<u32>) -> crate::assessment::facts::Tri {
    use crate::assessment::facts::Tri;
    match v {
        Some(1) => Tri::Off,
        Some(0) => Tri::On,
        _ => Tri::Unknown,
    }
}

#[cfg(windows)]
fn tri_from_enable(v: Option<u32>) -> crate::assessment::facts::Tri {
    use crate::assessment::facts::Tri;
    match v {
        Some(1) => Tri::On,
        Some(0) => Tri::Off,
        _ => Tri::Unknown,
    }
}

#[cfg(not(windows))]
fn collect_blocking(_elevated: bool) -> CollectorOutput {
    CollectorOutput::Unsupported("Security collector is Windows-only in V1".to_owned())
}
