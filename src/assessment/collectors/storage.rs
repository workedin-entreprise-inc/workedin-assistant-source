// Storage collector — fixed-disk volumes with total/free bytes and filesystem,
// via the Win32 disk APIs (no process spawn). Facts only; low-space judgement is
// left to the findings rules.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;

pub struct StorageCollector;

#[async_trait]
impl Collector for StorageCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::Storage,
            name: "Storage",
            category: Category::Storage,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 40,
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| {
                CollectorOutput::Failed(CollectorError::unexpected("storage collector task panicked"))
            })
    }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::facts::StorageInformation;
    use crate::assessment::platform::win;

    let volumes = win::fixed_volumes();
    if volumes.is_empty() {
        return CollectorOutput::Failed(CollectorError::unexpected(
            "no fixed volumes could be read",
        ));
    }
    CollectorOutput::Facts(CollectorFacts::Storage(StorageInformation { volumes }))
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Storage collector is Windows-only in V1".to_owned())
}
