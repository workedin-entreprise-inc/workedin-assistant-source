// An AssessmentProfile is a versioned, named recipe selecting which collectors
// (and optionally which rules) run. The platform supplies the profile id via the
// work/mission item — the Assistant never hardcodes "security".

use super::collector::CollectorId;

pub struct AssessmentProfile {
    pub id: String,
    pub version: u16,
    pub collectors: Vec<CollectorId>,
    /// Empty = all registered rules; otherwise only these codes.
    pub rule_codes: Vec<&'static str>,
}

impl AssessmentProfile {
    /// The "quick" profile — fast, security-focused subset (registry-only). Used
    /// by the legacy diagnostic facade so that screen stays snappy.
    pub fn quick() -> Self {
        Self {
            id: "quick".to_owned(),
            version: 1,
            collectors: vec![CollectorId::Device, CollectorId::Os, CollectorId::Security],
            rule_codes: Vec::new(),
        }
    }

    /// The "standard" profile — the full V1 catalog (adds Updates, Storage,
    /// Remote Access, Open Ports, Startup, User Accounts).
    pub fn standard() -> Self {
        Self {
            id: "standard".to_owned(),
            version: 1,
            collectors: vec![
                CollectorId::Device,
                CollectorId::Os,
                CollectorId::Security,
                CollectorId::Updates,
                CollectorId::Storage,
                CollectorId::RemoteAccess,
                CollectorId::OpenPorts,
                CollectorId::Startup,
                CollectorId::Accounts,
                CollectorId::InstalledApps,
                CollectorId::Services,
                CollectorId::Shares,
                CollectorId::Certificates,
                CollectorId::ScheduledTasks,
                CollectorId::NetworkDevices,
                CollectorId::Edr,
                CollectorId::Wifi,
            ],
            rule_codes: Vec::new(),
        }
    }

    /// The "standard-speedtest" profile — the standard catalog plus the opt-in
    /// internet speed test (WP-60). Requested only when the user opts into the
    /// bandwidth/time-costing speed test, so it never runs in a normal scan.
    pub fn standard_with_speed_test() -> Self {
        let mut p = Self::standard();
        p.id = "standard-speedtest".to_owned();
        p.collectors.push(CollectorId::SpeedTest);
        p
    }

    /// Resolve a profile by id (supplied by the platform). Unknown ids fall back
    /// to `standard` so an older Assistant still does something sensible.
    pub fn by_id(id: &str) -> Self {
        match id {
            "quick" => Self::quick(),
            "standard" | "deep" | "" => Self::standard(),
            "standard-speedtest" | "speedtest" => Self::standard_with_speed_test(),
            _ => Self::standard(),
        }
    }
}
