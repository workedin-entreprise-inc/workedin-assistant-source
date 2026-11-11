// Installed Applications collector — inventory from the Uninstall registry keys
// (HKLM 64/32-bit + HKCU). Facts only (name/version/publisher); the expert reads
// the list, the engine makes no judgement about which apps are "bad".

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;

/// Cap the inventory so a heavily-loaded machine can't produce an unbounded report.
const MAX_APPS: usize = 500;

pub struct InstalledAppsCollector;

#[async_trait]
impl Collector for InstalledAppsCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::InstalledApps,
            name: "Installed Applications",
            category: Category::Other,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 200,
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| {
                CollectorOutput::Failed(CollectorError::unexpected("installed-apps collector task panicked"))
            })
    }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::facts::{InstalledApp, InstalledApplicationsInformation};
    use crate::assessment::platform::win::{self, Hive};

    const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    const UNINSTALL_WOW: &str =
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    let mut apps: Vec<InstalledApp> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for (hive, base) in [
        (Hive::Hklm, UNINSTALL),
        (Hive::Hklm, UNINSTALL_WOW),
        (Hive::Hkcu, UNINSTALL),
    ] {
        for sub in win::reg_subkeys(hive, base) {
            let path = format!(r"{base}\{sub}");
            let Some(name) = win::reg_string_in(hive, &path, "DisplayName") else {
                continue; // updates / components without a display name
            };
            // SystemComponent=1 entries are hidden plumbing, not user apps.
            if win::reg_u32_in(hive, &path, "SystemComponent") == Some(1) {
                continue;
            }
            let key = name.to_lowercase();
            if !seen.insert(key) {
                continue;
            }
            apps.push(InstalledApp {
                name,
                version: win::reg_string_in(hive, &path, "DisplayVersion"),
                publisher: win::reg_string_in(hive, &path, "Publisher"),
            });
        }
    }

    apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    let count = apps.len() as u32;
    apps.truncate(MAX_APPS);

    CollectorOutput::Facts(CollectorFacts::InstalledApps(InstalledApplicationsInformation {
        apps,
        count,
    }))
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Installed Applications collector is Windows-only in V1".to_owned())
}
