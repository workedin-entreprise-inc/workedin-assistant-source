// Certificates collector — machine personal store (LocalMachine\My) expiry. Surfaces
// certificates that are expired or expiring soon. Facts only; PowerShell computes the
// days-to-expiry so no date math lives here. No private keys, no serials beyond subject.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;
use crate::assessment::facts::CertificateItem;

/// A certificate is "expiring" when it has this many days or fewer left (negative =
/// already expired).
const EXPIRY_THRESHOLD_DAYS: i64 = 30;

pub struct CertificatesCollector;

#[async_trait]
impl Collector for CertificatesCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::Certificates,
            name: "Certificates",
            category: Category::Security,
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
                CollectorOutput::Failed(CollectorError::unexpected("certificates collector task panicked"))
            })
    }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::facts::CertificatesInformation;
    use crate::assessment::platform::win;

    let out = win::run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-ChildItem Cert:\\LocalMachine\\My | ForEach-Object { [pscustomobject]@{ \
             subject = $_.Subject; \
             notAfter = $_.NotAfter.ToString('yyyy-MM-dd'); \
             days = [int]((New-TimeSpan -Start (Get-Date) -End $_.NotAfter).TotalDays) } } \
             | ConvertTo-Json -Compress",
        ],
    );

    let Some(json) = out else {
        return CollectorOutput::Failed(CollectorError::unexpected(
            "Get-ChildItem Cert: could not be run",
        ));
    };

    let all = parse_certs(&json);
    let total = all.len() as u32;
    let expiring = all
        .into_iter()
        .filter(|c| matches!(c.days_to_expiry, Some(d) if d <= EXPIRY_THRESHOLD_DAYS))
        .collect();

    CollectorOutput::Facts(CollectorFacts::Certificates(CertificatesInformation {
        total,
        expiring,
    }))
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Certificates collector is Windows-only in V1".to_owned())
}

/// Parse the `ConvertTo-Json` output of the cert query into items. Handles both the
/// single-object (one cert) and array (many certs) shapes. Pure → unit-testable.
pub fn parse_certs(json: &str) -> Vec<CertificateItem> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let items: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(a) => a.iter().collect(),
        serde_json::Value::Object(_) => vec![&value],
        _ => return Vec::new(),
    };
    items
        .into_iter()
        .filter_map(|v| {
            let subject = v.get("subject")?.as_str()?.to_string();
            Some(CertificateItem {
                subject,
                not_after: v.get("notAfter").and_then(|x| x.as_str()).map(String::from),
                days_to_expiry: v.get("days").and_then(|x| x.as_i64()),
            })
        })
        .collect()
}
