// Running Services collector — service inventory from the SCM registry, surfacing
// the classic "unquoted service path" privilege-escalation risk. Facts only; the
// finding rule decides severity.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;

pub struct ServicesCollector;

#[async_trait]
impl Collector for ServicesCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::Services,
            name: "Running Services",
            category: Category::Other,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 150,
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| {
                CollectorOutput::Failed(CollectorError::unexpected("services collector task panicked"))
            })
    }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::facts::{ServiceItem, ServicesInformation};
    use crate::assessment::platform::win::{self, Hive};

    const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

    let subkeys = win::reg_subkeys(Hive::Hklm, SERVICES);
    let total = subkeys.len() as u32;
    let mut unquoted_path_services = Vec::new();

    for name in subkeys {
        let path = format!(r"{SERVICES}\{name}");
        let Some(image_path) = win::reg_string_in(Hive::Hklm, &path, "ImagePath") else {
            continue;
        };
        if is_unquoted_path_risk(&image_path) {
            unquoted_path_services.push(ServiceItem {
                name: name.clone(),
                display_name: win::reg_string_in(Hive::Hklm, &path, "DisplayName"),
                image_path: Some(image_path),
            });
        }
    }

    CollectorOutput::Facts(CollectorFacts::Services(ServicesInformation {
        total,
        unquoted_path_services,
    }))
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Services collector is Windows-only in V1".to_owned())
}

/// True when a service's ImagePath is unquoted and the executable path contains a
/// space — the classic unquoted-service-path privilege-escalation condition.
/// Pure (no OS access) so it is unit-testable.
pub fn is_unquoted_path_risk(image_path: &str) -> bool {
    let p = image_path.trim();
    if p.is_empty() || p.starts_with('"') {
        return false;
    }
    // The executable path is everything up to and including ".exe"; args follow.
    let lower = p.to_lowercase();
    match lower.find(".exe") {
        Some(idx) => p[..idx + 4].contains(' '),
        None => false, // drivers (.sys) etc. aren't the target of this risk
    }
}
