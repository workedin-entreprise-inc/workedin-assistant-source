// Network-share finding rules. Facts in → finding out; no OS access.

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(NonDefaultShare));
}

/// SHARE-001 — non-default SMB shares are present (the built-in administrative
/// shares are excluded). Surfaced for the expert to evaluate exposure.
pub struct NonDefaultShare;
impl FindingRule for NonDefaultShare {
    fn code(&self) -> &'static str { "SHARE-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let shares = &a.shares.as_ref()?.non_default_shares;
        if shares.is_empty() {
            return None;
        }
        let mut finding = Finding::new(
            self.code(), self.version(), Category::Network, Severity::Low,
            "Non-default network shares",
            format!("{} non-default SMB share(s) are published on this machine.", shares.len()),
        )
        .with_param("count", shares.len());
        for s in shares {
            let path = s.path.as_deref().unwrap_or("");
            finding = finding.with_evidence(format!("{}: {path}", s.name));
        }
        Some(finding)
    }
}
