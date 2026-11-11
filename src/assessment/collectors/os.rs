// Operating System collector — name/edition/build/UBR, with the Windows-11 fix
// (registry ProductName still says "Windows 10" on 11; build >= 22000 = Win 11).
// Facts only.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;

/// Builds at/after which the OS is Windows 11.
const WIN11_MIN_BUILD: u32 = 22000;
/// Builds below this (pre–Windows 10) are unambiguously end-of-life.
const WIN10_MIN_BUILD: u32 = 10240;

pub struct OsCollector;

#[async_trait]
impl Collector for OsCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::Os,
            name: "Operating System",
            category: Category::OperatingSystem,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 10,
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| CollectorOutput::Failed(CollectorError::unexpected("os collector task panicked")))
    }
}

/// The product name to show, correcting the well-known registry quirk: ProductName
/// still reads "Windows 10" on 11. Pure.
pub fn friendly_product_name(registry_product: &str, build: u32) -> String {
    let is_windows_11 = build >= WIN11_MIN_BUILD;
    if is_windows_11 && registry_product.contains("Windows 10") {
        registry_product.replace("Windows 10", "Windows 11")
    } else if registry_product.is_empty() {
        if is_windows_11 { "Windows 11".to_owned() } else { "Windows".to_owned() }
    } else {
        registry_product.to_owned()
    }
}

/// This computer's product name ("Windows 11 Pro"), for reporting it outside a scan.
#[cfg(windows)]
pub fn product_name() -> String {
    use crate::assessment::platform::win;

    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let build = win::reg_string(base, "CurrentBuildNumber")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    friendly_product_name(&win::reg_string(base, "ProductName").unwrap_or_default(), build)
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::facts::{EolStatus, OperatingSystemInformation};
    use crate::assessment::platform::win;

    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let registry_product = win::reg_string(base, "ProductName").unwrap_or_default();
    let display_version = win::reg_string(base, "DisplayVersion");
    let edition = win::reg_string(base, "EditionID");
    let build: u32 = win::reg_string(base, "CurrentBuildNumber")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let ubr = win::reg_u32(base, "UBR");
    let install_date = win::reg_u32(base, "InstallDate").map(|v| v as u64);

    let is_windows_11 = build >= WIN11_MIN_BUILD;
    let product_name = friendly_product_name(&registry_product, build);

    let eol_status = if build >= WIN10_MIN_BUILD {
        EolStatus::Supported
    } else if build == 0 {
        EolStatus::Unknown
    } else {
        EolStatus::EndOfLife
    };

    let info = OperatingSystemInformation {
        product_name,
        edition,
        display_version,
        build,
        ubr,
        is_windows_11,
        install_date,
        uptime_secs: None, // Phase 3
        eol_status,
    };
    CollectorOutput::Facts(CollectorFacts::Os(info))
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("OS collector is Windows-only in V1".to_owned())
}

#[cfg(test)]
mod tests {
    use super::friendly_product_name;

    #[test]
    fn product_name_says_windows_11_on_a_windows_11_build() {
        assert_eq!(friendly_product_name("Windows 10 Pro", 26300), "Windows 11 Pro");
        assert_eq!(friendly_product_name("Windows 10 Pro", 19045), "Windows 10 Pro");
        assert_eq!(friendly_product_name("Windows 11 Home", 22631), "Windows 11 Home");
        assert_eq!(friendly_product_name("Windows Server 2022", 20348), "Windows Server 2022");
        assert_eq!(friendly_product_name("", 26300), "Windows 11");
        assert_eq!(friendly_product_name("", 0), "Windows");
    }
}
