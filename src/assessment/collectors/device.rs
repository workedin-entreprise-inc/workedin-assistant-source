// Device Information collector — make/model/serial/domain + form factor. Facts
// only. The device-type classification (WP-59) is pure and unit-tested; the same
// detector feeds the device-registration upload.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;
use crate::assessment::facts::DeviceType;

pub struct DeviceCollector;

#[async_trait]
impl Collector for DeviceCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::Device,
            name: "Device Information",
            category: Category::Device,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 1000, // registry reads + a PowerShell cold start for the CIM form-factor query
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| CollectorOutput::Failed(CollectorError::unexpected("device collector task panicked")))
    }
}

// --- Device-type classification (WP-59) ------------------------------------

// SMBIOS System Enclosure chassis types. A mobile form factor (clamshell or
// tablet/convertible/detachable) is a laptop; a stationary mains-powered box is a
// desktop; server-grade enclosures are servers.
//
// Ambiguous codes and why they land where they do:
//   13 All-in-One  -> Desktop: integrated display like a laptop, but stationary
//                     and mains-powered, so it's a desktop for IT purposes.
//   30/31/32 Tablet/Convertible/Detachable -> Laptop: portable, battery-powered
//                     devices; grouped with laptops even though not clamshells.
//   5 Pizza Box -> Desktop: historically rack-ish, but SMBIOS classes it as a
//                     desktop form factor.
//   24 Sealed-case PC -> Desktop; 25 Multi-system chassis / 29 Blade enclosure
//                     -> Server.
// Codes not listed (1 Other, 2 Unknown, 11 Hand Held, 12 Docking Station, …) are
// deliberately unrecognized so they don't force a guess.
const LAPTOP_CHASSIS: &[u16] = &[8, 9, 10, 14, 30, 31, 32];
const DESKTOP_CHASSIS: &[u16] = &[3, 4, 5, 6, 7, 13, 15, 16, 24, 35, 36];
const SERVER_CHASSIS: &[u16] = &[17, 23, 25, 28, 29];

fn chassis_class(code: u16) -> Option<DeviceType> {
    if LAPTOP_CHASSIS.contains(&code) {
        Some(DeviceType::Laptop)
    } else if DESKTOP_CHASSIS.contains(&code) {
        Some(DeviceType::Desktop)
    } else if SERVER_CHASSIS.contains(&code) {
        Some(DeviceType::Server)
    } else {
        None
    }
}

/// Classify the device form factor from its signals. Pure → unit-testable.
///
/// Precedence:
/// 1. A server OS (`os_product_type` 2 = domain controller, 3 = server) is a
///    SERVER regardless of chassis.
/// 2. Otherwise the chassis decides, as long as the recognized chassis codes
///    agree on one class. Codes that disagree → ambiguous.
/// 3. If the chassis is unknown/ambiguous, a present battery means LAPTOP (a
///    reliable mobile signal). Absence of a battery is NOT evidence of a desktop
///    (a laptop can report none), so that stays UNKNOWN — never a guess.
pub fn classify_device_type(
    chassis: &[u16],
    has_battery: bool,
    os_product_type: Option<u8>,
) -> DeviceType {
    if matches!(os_product_type, Some(2) | Some(3)) {
        return DeviceType::Server;
    }

    // Reduce the recognized chassis codes to a single class, or None if they
    // disagree or none are recognized.
    let mut class: Option<DeviceType> = None;
    for &code in chassis {
        if let Some(c) = chassis_class(code) {
            match class {
                None => class = Some(c),
                Some(existing) if existing == c => {}
                Some(_) => return battery_fallback(has_battery), // conflicting codes → ambiguous
            }
        }
    }

    match class {
        Some(c) => c,
        None => battery_fallback(has_battery),
    }
}

/// With no decisive chassis signal: a battery means laptop; otherwise unknown.
fn battery_fallback(has_battery: bool) -> DeviceType {
    if has_battery {
        DeviceType::Laptop
    } else {
        DeviceType::Unknown
    }
}

/// Parse the device-signals PowerShell JSON `{chassis:[u16], battery:bool,
/// producttype:u8}` into its parts. Pure → unit-testable; missing/garbled input
/// yields empty chassis, no battery, no product type (→ classify returns Unknown).
pub fn parse_device_signals(json: &str) -> (Vec<u16>, bool, Option<u8>) {
    let v: serde_json::Value = match serde_json::from_str(json.trim()) {
        Ok(v) => v,
        Err(_) => return (Vec::new(), false, None),
    };
    // `chassis` is normally an array, but Windows PowerShell 5.1's ConvertTo-Json
    // can emit a single value as a scalar, so accept both.
    let chassis = match &v["chassis"] {
        serde_json::Value::Array(a) => {
            a.iter().filter_map(|x| x.as_u64().map(|n| n as u16)).collect()
        }
        serde_json::Value::Number(n) => n.as_u64().map(|n| vec![n as u16]).unwrap_or_default(),
        _ => Vec::new(),
    };
    let battery = v["battery"].as_bool().unwrap_or(false);
    let producttype = v["producttype"].as_u64().map(|n| n as u8);
    (chassis, battery, producttype)
}

/// Detect the device form factor from Win32_SystemEnclosure / Win32_Battery /
/// Win32_OperatingSystem. Returns `Unknown` when the query fails. Run once per
/// assessment by the device collector (not cached: a single transient CIM failure
/// must not pin the whole process to Unknown).
#[cfg(windows)]
pub fn detect_device_type() -> DeviceType {
    use crate::assessment::platform::win;
    let out = win::run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$e = Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue | Select-Object -First 1; \
             $b = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue).Count; \
             $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue; \
             [pscustomobject]@{ chassis = @($e.ChassisTypes); battery = ($b -gt 0); producttype = $os.ProductType } | \
             ConvertTo-Json -Compress",
        ],
    );
    match out {
        Some(json) => {
            let (chassis, battery, producttype) = parse_device_signals(&json);
            classify_device_type(&chassis, battery, producttype)
        }
        None => DeviceType::Unknown,
    }
}

#[cfg(not(windows))]
pub fn detect_device_type() -> DeviceType {
    DeviceType::Unknown
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::facts::DeviceSnapshot;
    use crate::assessment::platform::win;

    let hostname = std::env::var("COMPUTERNAME").unwrap_or_default();
    let bios = r"HARDWARE\DESCRIPTION\System\BIOS";
    let snapshot = DeviceSnapshot {
        hostname,
        manufacturer: win::reg_string(bios, "SystemManufacturer"),
        model: win::reg_string(bios, "SystemProductName"),
        serial: None, // Phase 3: WMI Win32_BIOS.SerialNumber
        domain_or_workgroup: std::env::var("USERDOMAIN").ok(),
        device_type: Some(detect_device_type()),
    };
    CollectorOutput::Facts(CollectorFacts::Device(snapshot))
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Device collector is Windows-only in V1".to_owned())
}
