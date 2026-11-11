// EDR finding rules (WP-58). The absence of any endpoint detection & response
// agent is the single biggest endpoint gap, so it is a High finding — but only
// when detection actually ran (Unknown never raises).

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::facts::Tri;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(NoEdrAgent));
}

/// EDR-001 — no endpoint detection & response agent is running.
pub struct NoEdrAgent;
impl FindingRule for NoEdrAgent {
    fn code(&self) -> &'static str { "EDR-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        // Only fire when detection ran and found no active agent. Unknown (the
        // collector could not enumerate services) raises nothing — an honest
        // non-result, never a false "missing".
        match a.edr.as_ref()?.edr_present {
            Tri::Off => Some(Finding::new(
                self.code(), self.version(), Category::Security, Severity::High,
                "No endpoint detection and response agent",
                "No EDR agent is running on this device. Antivirus alone does not detect or respond to advanced threats.".to_string(),
            )),
            Tri::On | Tri::Unknown => None,
        }
    }
}
