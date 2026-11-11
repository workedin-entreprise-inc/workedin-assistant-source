// The immutable, self-contained Assessment — the aggregate itself (no separate
// AssessmentFacts layer). Everything needed to interpret a report lives inside
// it: manifest (what ran), metadata (identity/versions/timings), device snapshot,
// typed facts, per-collector results, findings, and a severity-count summary.
// There is NO numeric health score.

use serde::Serialize;

use super::collector::{CollectorId, CollectorResult};
use super::error::CollectorStatus;
use super::facts::{
    CertificatesInformation, DeviceSnapshot, EdrInformation, InstalledApplicationsInformation,
    NetworkDevicesInformation, OpenPortsInformation, OperatingSystemInformation,
    RemoteAccessInformation, ScheduledTasksInformation, ServicesInformation, SharesInformation,
    SpeedTestInformation, StartupInformation, StorageInformation, UserAccountsInformation,
    WifiInformation, WindowsSecurityInformation, WindowsUpdatesInformation,
};
use super::findings::{Finding, Severity};

pub const SCHEMA_VERSION: u16 = 1;
pub const ASSESSMENT_VERSION: u16 = 1;

/// Qualitative posture derived from severity counts — never a 0..100 number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityStatus {
    Healthy,
    NeedsAttention,
    AtRisk,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct SeverityCounts {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub info: u32,
}

impl SeverityCounts {
    pub fn tally(findings: &[Finding]) -> Self {
        let mut c = Self::default();
        for f in findings {
            match f.severity {
                Severity::Critical => c.critical += 1,
                Severity::High => c.high += 1,
                Severity::Medium => c.medium += 1,
                Severity::Low => c.low += 1,
                Severity::Info => c.info += 1,
            }
        }
        c
    }

    /// Derive the qualitative status (the only "score" we expose).
    pub fn status(&self) -> SecurityStatus {
        if self.critical > 0 || self.high > 0 {
            SecurityStatus::AtRisk
        } else if self.medium > 0 || self.low > 0 {
            SecurityStatus::NeedsAttention
        } else {
            SecurityStatus::Healthy
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct CollectorCounts {
    pub ok: u32,
    pub partial: u32,
    pub failed: u32,
    pub skipped: u32,
    pub unsupported: u32,
}

impl CollectorCounts {
    pub fn tally(results: &[CollectorResult]) -> Self {
        let mut c = Self::default();
        for r in results {
            match r.status {
                CollectorStatus::Success => c.ok += 1,
                CollectorStatus::Partial => c.partial += 1,
                CollectorStatus::Failed => c.failed += 1,
                CollectorStatus::Skipped => c.skipped += 1,
                CollectorStatus::Unsupported => c.unsupported += 1,
            }
        }
        c
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AssessmentSummary {
    pub status: SecurityStatus,
    pub counts: SeverityCounts,
    pub collectors: CollectorCounts,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AssessmentStatistics {
    pub total_ms: u32,
    pub collectors_run: u32,
}

/// Self-describing: exactly which profile (and version) ran which collectors.
#[derive(Debug, Clone, Serialize)]
pub struct AssessmentManifest {
    pub profile: String,
    pub profile_version: u16,
    pub collectors: Vec<CollectorId>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssessmentMetadata {
    pub assessment_uid: String,
    pub device_uid: String,
    pub schema_version: u16,
    pub assessment_version: u16,
    pub assistant_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_request_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mission_id: Option<i64>,
    pub started_at: u64,
    pub completed_at: u64,
    pub duration_ms: u32,
}

/// Optional links tying a run to the platform work that requested it. Set when an
/// assessment is triggered from a mission; `None` for ad-hoc UI runs. Flows into
/// the report metadata so the upload can associate the report with the mission.
#[derive(Debug, Clone, Default)]
pub struct AssessmentLinks {
    pub mission_id: Option<i64>,
    pub service_request_id: Option<i64>,
    /// The server the requesting work's speed test measures against (WP-60), when
    /// the platform names one; the speed test otherwise uses the API server.
    pub speed_test_server: Option<String>,
}

/// IMMUTABLE, self-contained snapshot. Built once by the engine, never mutated.
#[derive(Debug, Clone, Serialize)]
pub struct Assessment {
    pub manifest: AssessmentManifest,
    pub metadata: AssessmentMetadata,
    pub device: DeviceSnapshot,
    // Typed facts inline (Option = collector absent / unsupported / failed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<OperatingSystemInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<WindowsSecurityInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updates: Option<WindowsUpdatesInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage: Option<StorageInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_access: Option<RemoteAccessInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_ports: Option<OpenPortsInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub startup: Option<StartupInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accounts: Option<UserAccountsInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_apps: Option<InstalledApplicationsInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<ServicesInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shares: Option<SharesInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificates: Option<CertificatesInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheduled_tasks: Option<ScheduledTasksInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_devices: Option<NetworkDevicesInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edr: Option<EdrInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wifi: Option<WifiInformation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_test: Option<SpeedTestInformation>,
    pub collector_results: Vec<CollectorResult>,
    pub findings: Vec<Finding>,
    pub summary: AssessmentSummary,
    pub statistics: AssessmentStatistics,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl Assessment {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }
}
