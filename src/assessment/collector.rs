// The Collector seam: a unit that gathers raw FACTS about one domain.
// Collectors never assign severity, never recommend, never talk to the platform
// or AI, and must not panic — they return typed facts, `Unsupported`, or a
// structured failure.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde::Serialize;

use super::error::CollectorError;
use super::facts::{
    CertificatesInformation, DeviceSnapshot, EdrInformation, InstalledApplicationsInformation,
    NetworkDevicesInformation, OpenPortsInformation, OperatingSystemInformation,
    RemoteAccessInformation, ScheduledTasksInformation, ServicesInformation, SharesInformation,
    SpeedTestInformation, StartupInformation, StorageInformation, UserAccountsInformation,
    WifiInformation, WindowsSecurityInformation, WindowsUpdatesInformation,
};

/// Stable identity of a collector. Grows by adding variants (Open/Closed); the
/// kebab string is the wire/registry id and must never change for a given variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CollectorId {
    Device,
    Os,
    Security,
    Updates,
    Storage,
    RemoteAccess,
    OpenPorts,
    Startup,
    Accounts,
    InstalledApps,
    Services,
    Shares,
    Certificates,
    ScheduledTasks,
    NetworkDevices,
    Edr,
    Wifi,
    SpeedTest,
}

impl CollectorId {
    pub fn as_str(&self) -> &'static str {
        match self {
            CollectorId::Device => "device",
            CollectorId::Os => "os",
            CollectorId::Security => "security",
            CollectorId::Updates => "updates",
            CollectorId::Storage => "storage",
            CollectorId::RemoteAccess => "remote-access",
            CollectorId::OpenPorts => "open-ports",
            CollectorId::Startup => "startup",
            CollectorId::Accounts => "accounts",
            CollectorId::InstalledApps => "installed-apps",
            CollectorId::Services => "services",
            CollectorId::Shares => "shares",
            CollectorId::Certificates => "certificates",
            CollectorId::ScheduledTasks => "scheduled-tasks",
            CollectorId::NetworkDevices => "network-devices",
            CollectorId::Edr => "edr",
            CollectorId::Wifi => "wifi",
            CollectorId::SpeedTest => "speed-test",
        }
    }
}

/// High-level grouping for UI/report organization. Assigned by the collector's
/// metadata and carried onto findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Device,
    OperatingSystem,
    Security,
    Updates,
    Storage,
    Network,
    Accounts,
    Performance,
    Other,
}

/// Static description of a collector (no runtime cost). Recorded in the report.
#[derive(Debug, Clone, Serialize)]
pub struct CollectorMeta {
    pub id: CollectorId,
    pub name: &'static str,
    pub category: Category,
    pub version: u16,
    #[serde(skip)]
    pub dependencies: &'static [CollectorId],
    pub requires_elevation: bool,
    pub est_ms: u32,
    pub parallel_safe: bool,
}

/// Cooperative cancellation handed to collectors via the context. Kept dependency
/// free (no tokio-util) — a shared flag the engine flips and collectors poll.
#[derive(Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Read-only inputs shared with every collector. No &mut, no global mutation.
#[derive(Clone)]
pub struct CollectorContext {
    pub cancel: Cancel,
    pub started_at: u64,
    /// Whether the process is running elevated (admin). Collectors that need
    /// elevation for full data degrade to `Partial`/`Unsupported` when false.
    pub elevated: bool,
    /// The server the speed test measures against, when the platform named one for
    /// this run (WP-60); `None` means the API server.
    pub speed_test_server: Option<String>,
}

/// The typed payload a collector produces; the engine merges it into the matching
/// `Assessment` field. A new collector adds one variant here + one field on
/// `Assessment` (see report.rs).
#[derive(Debug, Clone)]
pub enum CollectorFacts {
    Device(DeviceSnapshot),
    Os(OperatingSystemInformation),
    Security(WindowsSecurityInformation),
    Updates(WindowsUpdatesInformation),
    Storage(StorageInformation),
    RemoteAccess(RemoteAccessInformation),
    OpenPorts(OpenPortsInformation),
    Startup(StartupInformation),
    Accounts(UserAccountsInformation),
    InstalledApps(InstalledApplicationsInformation),
    Services(ServicesInformation),
    Shares(SharesInformation),
    Certificates(CertificatesInformation),
    ScheduledTasks(ScheduledTasksInformation),
    NetworkDevices(NetworkDevicesInformation),
    Edr(EdrInformation),
    Wifi(WifiInformation),
    SpeedTest(SpeedTestInformation),
}

/// What `collect()` returns: facts, facts-but-incomplete, an honest "not
/// supported here", or a failure.
pub enum CollectorOutput {
    Facts(CollectorFacts),
    /// Facts gathered, but some inputs were unavailable (e.g. needed elevation).
    Partial(CollectorFacts, String),
    Unsupported(String),
    Failed(CollectorError),
}

/// Recorded per collector in the report (status + version + timing).
#[derive(Debug, Clone, Serialize)]
pub struct CollectorResult {
    pub id: CollectorId,
    pub version: u16,
    pub status: super::error::CollectorStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<CollectorError>,
    pub started_at: u64,
    pub duration_ms: u32,
}

/// The Collector trait. Implementations live under `collectors/`, one file each.
#[async_trait]
pub trait Collector: Send + Sync {
    fn meta(&self) -> CollectorMeta;
    fn dependencies(&self) -> &'static [CollectorId] {
        &[]
    }
    /// Read-only; MUST NOT panic. Return facts, `Unsupported`, or a `Failed`.
    async fn collect(&self, ctx: &CollectorContext) -> CollectorOutput;
}
