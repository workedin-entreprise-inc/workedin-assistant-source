// Network Shares collector — non-default SMB shares from `net share`. The built-in
// administrative shares (C$, ADMIN$, IPC$, …) are excluded. Facts only.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;
use crate::assessment::facts::ShareItem;

pub struct SharesCollector;

#[async_trait]
impl Collector for SharesCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::Shares,
            name: "Network Shares",
            category: Category::Network,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 80,
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| {
                CollectorOutput::Failed(CollectorError::unexpected("shares collector task panicked"))
            })
    }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::facts::SharesInformation;
    use crate::assessment::platform::win;

    match win::run("net", &["share"]) {
        Some(out) => CollectorOutput::Facts(CollectorFacts::Shares(SharesInformation {
            non_default_shares: parse_shares(&out),
        })),
        None => CollectorOutput::Failed(CollectorError::unexpected("net share could not be run")),
    }
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Network Shares collector is Windows-only in V1".to_owned())
}

/// Parse `net share` output into non-default shares (default admin shares end in
/// `$` and are dropped). Pure (no OS access) → unit-testable.
pub fn parse_shares(out: &str) -> Vec<ShareItem> {
    let mut shares = Vec::new();
    for line in out.lines() {
        let mut tokens = line.split_whitespace();
        let Some(name) = tokens.next() else { continue };
        let lower_line = line.to_lowercase();
        // Skip header / separator / footer and the built-in administrative shares.
        if name.ends_with('$')
            || name.starts_with('-')
            || name.eq_ignore_ascii_case("Share")
            || lower_line.contains("command completed")
        {
            continue;
        }
        let path = tokens
            .next()
            .filter(|t| t.contains(':') || t.starts_with('\\'))
            .map(|s| s.to_string());
        shares.push(ShareItem {
            name: name.to_string(),
            path,
        });
    }
    shares
}
