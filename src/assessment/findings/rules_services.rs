// Running-services finding rules. Facts in → finding out; no OS access.

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(UnquotedServicePath));
}

/// SVC-001 — one or more services have an unquoted ImagePath containing a space,
/// the classic unquoted-service-path local privilege-escalation condition.
pub struct UnquotedServicePath;
impl FindingRule for UnquotedServicePath {
    fn code(&self) -> &'static str { "SVC-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let services = &a.services.as_ref()?.unquoted_path_services;
        if services.is_empty() {
            return None;
        }
        let mut finding = Finding::new(
            self.code(), self.version(), Category::Other, Severity::High,
            "Unquoted service path",
            format!(
                "{} service(s) have an unquoted executable path that contains a space.",
                services.len()
            ),
        )
        .with_param("count", services.len());
        for s in services {
            let path = s.image_path.as_deref().unwrap_or("");
            finding = finding.with_evidence(format!("{}: {path}", s.name));
        }
        Some(finding)
    }
}
