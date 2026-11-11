// Typed fact structs — the raw, objective output of collectors. No severity, no
// judgement; just normalized facts. Each becomes an Option<..> field on
// `Assessment`. Phase 1 ships Device / OS / Windows Security; Phase 3 adds the
// rest (Updates, Storage, RemoteAccess, OpenPorts, Startup, Accounts) by adding
// a struct here + a field on `Assessment` + a `CollectorFacts` variant.

use serde::Serialize;

/// Physical form factor of the device (WP-59). Derived from the chassis type,
/// battery presence and the OS product type. `Unknown` when the signals are
/// absent or disagree — never a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceType {
    Laptop,
    Desktop,
    Server,
    #[default]
    Unknown,
}

/// Immutable, point-in-time copy of device identity embedded in every report, so
/// the assessment stays interpretable even after the platform Device row changes.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DeviceSnapshot {
    pub hostname: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_or_workgroup: Option<String>,
    /// Form factor (WP-59). `Some("laptop"|"desktop"|"server"|"unknown")` when
    /// classification ran; omitted (`None`) on non-Windows or when not collected,
    /// so older reports without the field still parse.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_type: Option<DeviceType>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EolStatus {
    Supported,
    ApproachingEol,
    EndOfLife,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct OperatingSystemInformation {
    pub product_name: String, // friendly, corrected name (e.g. "Windows 11 Pro")
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_version: Option<String>, // e.g. "23H2"
    pub build: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ubr: Option<u32>, // update build revision
    pub is_windows_11: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_date: Option<u64>, // unix seconds
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_secs: Option<u64>,
    pub eol_status: EolStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tri {
    On,
    Off,
    Unknown,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FirewallProfiles {
    pub domain: Option<bool>,
    pub private: Option<bool>,
    pub public: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BitlockerState {
    On,
    Off,
    Unknown,
    Unsupported,
}

/// A security product as reported by Windows Security Center
/// (`root/SecurityCenter2`), or detected by its service on Windows Server where
/// Security Center is absent. The lists on [`WindowsSecurityInformation`] carry
/// every product Security Center reports (Microsoft's own Defender / Windows
/// Firewall included, so the platform can show their names); the rules use
/// [`WindowsSecurityInformation::active_third_party_av`] /
/// [`is_microsoft_security_product`] to tell Microsoft's from third-party ones, so
/// a scan doesn't falsely report "antivirus off" when e.g. ESET or SentinelOne has
/// turned Defender passive (WP-57).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SecurityProduct {
    pub name: String,
    /// Present AND actively protecting (real-time on / enabled).
    pub enabled: bool,
    /// Definitions up to date. `None` when unknown — firewall products, or a
    /// service-only detection that can't read update state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_to_date: Option<bool>,
    /// Security Center `instanceGuid` — stable across OS locales. Defender always
    /// uses a well-known GUID, so we identify Microsoft's own AV by this rather
    /// than the (localizable) display name. `None` for service-fallback detections.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance_guid: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WindowsSecurityInformation {
    pub firewall: FirewallProfiles,
    pub defender_realtime: Tri,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub defender_signature_age_days: Option<u32>,
    pub tamper_protection: Tri,
    pub uac_enabled: Tri,
    /// Raw ConsentPromptBehaviorAdmin (0 = elevate silently — weak; higher = prompts).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uac_admin_consent: Option<u32>,
    pub smartscreen: Tri,
    pub secure_boot: Tri,
    pub bitlocker_system_volume: BitlockerState,
    /// Hardening posture (On = the weak state is present).
    pub smb1_enabled: Tri,
    pub llmnr_enabled: Tri,
    pub autorun_enabled: Tri,
    /// Every antivirus product Security Center reports (Microsoft's included), or
    /// the service fallback on Server; rules use `active_third_party_av()` /
    /// `is_microsoft_security_product()` to tell them apart. Defender's own
    /// real-time state also lives in `defender_realtime`.
    pub antivirus_products: Vec<SecurityProduct>,
    /// Every firewall product Security Center reports (Microsoft's included);
    /// rules use `is_microsoft_security_product()` to tell them apart. Windows
    /// Firewall's per-profile state also lives in `firewall`.
    pub firewall_products: Vec<SecurityProduct>,
}

impl WindowsSecurityInformation {
    /// The first active non-Microsoft antivirus product, if any. The AV rules use
    /// this so a passive Defender alongside an active third-party AV is not "off".
    pub fn active_third_party_av(&self) -> Option<&SecurityProduct> {
        self.antivirus_products
            .iter()
            .find(|p| p.enabled && !is_microsoft_security_product(&p.name, p.instance_guid.as_deref()))
    }
    /// A non-Microsoft antivirus is actively protecting.
    pub fn has_active_third_party_av(&self) -> bool {
        self.active_third_party_av().is_some()
    }
    /// A third-party firewall is active — suppresses FW-001 when it covers the role.
    /// Windows' own firewall never registers as a Security Center `FirewallProduct`
    /// (its state lives in `firewall`), so any product present here is third-party;
    /// we deliberately apply no name check on the firewall side, which keeps this
    /// locale-proof (e.g. a Spanish "Firewall de Windows" can't be misread) (WP-57).
    pub fn has_active_firewall_product(&self) -> bool {
        self.firewall_products.iter().any(|p| p.enabled)
    }
}

/// Microsoft Defender's well-known Security Center `instanceGuid`
/// (AntiVirusProduct / AntiSpywareProduct) — stable across OS locales.
pub const DEFENDER_INSTANCE_GUID: &str = "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";

/// True for Microsoft's own antivirus (Defender). Prefers the stable `instanceGuid`
/// (locale-proof), then falls back to a case-insensitive display-name match. Used
/// on the antivirus side only, so Defender isn't counted as third-party coverage —
/// its state lives in `defender_realtime`. The firewall side needs no equivalent:
/// Windows' firewall never registers as a Security Center product. Pure; unit-tested.
pub fn is_microsoft_security_product(name: &str, instance_guid: Option<&str>) -> bool {
    if instance_guid.is_some_and(|g| g.trim().eq_ignore_ascii_case(DEFENDER_INSTANCE_GUID)) {
        return true;
    }
    let n = name.to_ascii_lowercase();
    n.contains("windows defender") || n.contains("microsoft defender")
}

impl Default for WindowsSecurityInformation {
    fn default() -> Self {
        Self {
            firewall: FirewallProfiles::default(),
            defender_realtime: Tri::Unknown,
            defender_signature_age_days: None,
            tamper_protection: Tri::Unknown,
            uac_enabled: Tri::Unknown,
            uac_admin_consent: None,
            smartscreen: Tri::Unknown,
            secure_boot: Tri::Unknown,
            bitlocker_system_volume: BitlockerState::Unknown,
            smb1_enabled: Tri::Unknown,
            llmnr_enabled: Tri::Unknown,
            autorun_enabled: Tri::Unknown,
            antivirus_products: Vec::new(),
            firewall_products: Vec::new(),
        }
    }
}

// --- Endpoint Detection & Response (WP-58) ---------------------------------

/// One detected endpoint detection & response (EDR) agent. Distinct from the
/// antivirus products in [`WindowsSecurityInformation`]: an AV (even Defender's
/// real-time protection) is NOT an EDR. `running` tells an installed-but-stopped
/// agent apart from an active one.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EdrProduct {
    pub name: String,
    /// At least one of the product's services is currently running.
    pub running: bool,
}

/// EDR posture of the device (WP-58). Separate from antivirus: the biggest gap a
/// scan can surface is the total absence of any EDR agent.
#[derive(Debug, Clone, Serialize)]
pub struct EdrInformation {
    /// On = an EDR agent is running; Off = none found although detection ran;
    /// Unknown = detection could not run (e.g. the service query failed).
    pub edr_present: Tri,
    /// Every EDR agent detected, running or installed-but-stopped.
    pub edr_products: Vec<EdrProduct>,
}

impl Default for EdrInformation {
    fn default() -> Self {
        Self { edr_present: Tri::Unknown, edr_products: Vec::new() }
    }
}

// --- Wi-Fi security of the current network (WP-60) -------------------------

/// Security of the currently associated wireless network, strongest-named first.
/// `Open` = no encryption; `Wep` and `Wpa` (WPA1/TKIP-era) are deprecated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WifiSecurity {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
    Unknown,
}

/// The active wireless connection (WP-60). A wired-only device (or Wi-Fi radio
/// off) is `connected = false` with `security = None` — "not applicable", never
/// "insecure". Captures only the current network; no scan of nearby networks and
/// no speed test. The SSID is deliberately NOT stored: a network name can identify
/// a person or place and nothing downstream needs it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct WifiInformation {
    pub connected: bool,
    /// Security of the current network; `None` when not connected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<WifiSecurity>,
    /// Normalized cipher token (CCMP / GCMP / TKIP / WEP / NONE), so a weak cipher
    /// (e.g. WPA2-TKIP) is visible even when the authentication looks modern.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
}

impl WifiInformation {
    /// The current Wi-Fi uses weak or no encryption (open, WEP, WPA1, or any
    /// TKIP cipher). Only meaningful when `connected`.
    pub fn is_weak(&self) -> bool {
        if !self.connected {
            return false;
        }
        let weak_cipher = matches!(self.cipher.as_deref(), Some("TKIP") | Some("WEP") | Some("NONE"));
        matches!(self.security, Some(WifiSecurity::Open | WifiSecurity::Wep | WifiSecurity::Wpa))
            || weak_cipher
    }
}

// --- Internet speed test (WP-60, opt-in) -----------------------------------

/// Result of the optional download/upload throughput test against the Workedin
/// server (WP-60). Opt-in only (its own profile), never part of a normal scan. A
/// direction that failed, timed out, or was rate-limited is `None` (Unknown) —
/// never a 0 Mbit/s reading.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SpeedTestInformation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<f64>,
    /// When the test ran (unix seconds, UTC).
    pub measured_at: u64,
    /// The server the test ran against (the API host).
    pub server: String,
}

// --- Windows Updates (Phase 3) ---------------------------------------------

/// Update posture from the WindowsUpdate registry (policy + last results). WUA
/// COM enumeration of pending counts is a future enrichment.
#[derive(Debug, Clone, Default, Serialize)]
pub struct WindowsUpdatesInformation {
    /// AUOptions policy: 1 = disabled, 2 = notify, 3 = download+notify, 4 = auto.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub au_option: Option<u32>,
    /// Raw "yyyy-MM-dd HH:mm:ss" from the WUA install results key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_install_time: Option<String>,
    /// Days since the last successful update install (derived from last_install_time).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_install_age_days: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_search_time: Option<String>,
    /// A reboot is pending to finish installing updates.
    pub pending_reboot: bool,
}

// --- Storage (Phase 3) -----------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct VolumeInfo {
    pub letter: String, // "C:"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<String>,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub percent_free: u8,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct StorageInformation {
    pub volumes: Vec<VolumeInfo>,
}

// --- Remote access (Phase 3) -----------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct RemoteAccessInformation {
    pub rdp_enabled: Tri,
    pub nla_required: Tri,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdp_port: Option<u32>,
    pub winrm_enabled: Tri,
}

impl Default for RemoteAccessInformation {
    fn default() -> Self {
        Self {
            rdp_enabled: Tri::Unknown,
            nla_required: Tri::Unknown,
            rdp_port: None,
            winrm_enabled: Tri::Unknown,
        }
    }
}

// --- Open ports (Phase 3) --------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ListenerInfo {
    pub proto: String, // "TCP" | "UDP"
    pub local_addr: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct OpenPortsInformation {
    pub listeners: Vec<ListenerInfo>,
}

// --- Startup (Phase 3) -----------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct StartupEntry {
    pub name: String,
    pub command: String,
    pub location: String, // e.g. "HKLM Run", "HKCU Run", "Startup folder"
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct StartupInformation {
    pub entries: Vec<StartupEntry>,
    pub count: u32,
}

// --- User accounts (Phase 3) -----------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct AccountInfo {
    pub name: String,
    pub enabled: bool,
    pub is_admin: bool,
    pub password_never_expires: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserAccountsInformation {
    pub local_users: Vec<AccountInfo>,
    pub guest_enabled: Tri,
    pub auto_logon: Tri,
    /// Local password policy (from `net accounts`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_password_length: Option<u32>,
    /// Account lockout threshold; 0 = no lockout.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lockout_threshold: Option<u32>,
}

impl Default for UserAccountsInformation {
    fn default() -> Self {
        Self {
            local_users: Vec::new(),
            guest_enabled: Tri::Unknown,
            auto_logon: Tri::Unknown,
            min_password_length: None,
            lockout_threshold: None,
        }
    }
}

// --- Installed Applications (breadth) --------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct InstalledApp {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct InstalledApplicationsInformation {
    pub apps: Vec<InstalledApp>,
    pub count: u32,
}

// --- Running Services (breadth) --------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ServiceItem {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ServicesInformation {
    pub total: u32,
    /// Services whose ImagePath is unquoted and contains a space (privesc risk).
    pub unquoted_path_services: Vec<ServiceItem>,
}

// --- Network shares (breadth) ----------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ShareItem {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SharesInformation {
    /// Shares other than the built-in administrative ones (C$, ADMIN$, IPC$, …).
    pub non_default_shares: Vec<ShareItem>,
}

// --- Certificates (breadth) ------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct CertificateItem {
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_to_expiry: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CertificatesInformation {
    pub total: u32,
    /// Machine certificates that are expired or expiring soon.
    pub expiring: Vec<CertificateItem>,
}

// --- Scheduled tasks (breadth) ---------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ScheduledTaskItem {
    pub name: String,
    pub path: String, // task folder, e.g. "\\Microsoft\\Windows\\"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>, // the executable the action launches
    pub enabled: bool,
    pub run_at_logon: bool,
    pub run_at_boot: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ScheduledTasksInformation {
    pub total: u32,
    /// Tasks whose action runs from outside the Windows/Program Files system
    /// directories (the autorun surface worth the expert's attention).
    pub non_system_tasks: Vec<ScheduledTaskItem>,
}

// --- Network devices (LAN inventory) ---------------------------------------

/// A single device discovered on the local subnet via active ping-sweep + ARP.
/// Inventory only — IP/MAC/vendor/hostname; NO port scanning.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DiscoveredDevice {
    pub ip: String,
    pub mac: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Which protocol produced `hostname` ("mdns" | "rdns" | "netbios" | "llmnr").
    /// Additive field — older backends ignore it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname_source: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct NetworkDevicesInformation {
    pub devices: Vec<DiscoveredDevice>,
    /// Pre-truncation total (devices may be capped at MAX_DEVICES).
    pub count: u32,
    /// This computer's own network adapter addresses (WP-56), lowercase colon
    /// form, so the platform can tell it apart when another scanned computer
    /// lists it among the devices it found. Additive field — older backends
    /// ignore it; omitted when none could be read.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub local_macs: Vec<String>,
}
