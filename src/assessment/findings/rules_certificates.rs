// Certificate finding rules. Facts in → finding out; no OS access.

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(ExpiringCertificate));
}

/// CERT-001 — machine certificates are expired or expiring within the collector's
/// threshold window.
pub struct ExpiringCertificate;
impl FindingRule for ExpiringCertificate {
    fn code(&self) -> &'static str { "CERT-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let expiring = &a.certificates.as_ref()?.expiring;
        if expiring.is_empty() {
            return None;
        }
        // Anything already past expiry lifts the severity.
        let has_expired = expiring.iter().any(|c| matches!(c.days_to_expiry, Some(d) if d < 0));
        let severity = if has_expired { Severity::High } else { Severity::Medium };
        let mut finding = Finding::new(
            self.code(), self.version(), Category::Security, severity,
            "Expired or expiring certificates",
            format!(
                "{} machine certificate(s) are expired or expiring soon.",
                expiring.len()
            ),
        )
        .with_param("count", expiring.len());
        for c in expiring {
            let when = match c.days_to_expiry {
                Some(d) if d < 0 => format!("expired {} day(s) ago", -d),
                Some(d) => format!("expires in {d} day(s)"),
                None => "expiry unknown".to_string(),
            };
            finding = finding.with_evidence(format!("{}: {when}", c.subject));
        }
        Some(finding)
    }
}
