// Startup finding rules. Facts in → finding out; no OS access.

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(ExcessiveStartupApps));
}

/// Above this many autorun entries, startup is flagged as heavy.
const MANY_STARTUP_ENTRIES: u32 = 12;

/// STARTUP-001 — an unusually large number of startup programs.
pub struct ExcessiveStartupApps;
impl FindingRule for ExcessiveStartupApps {
    fn code(&self) -> &'static str { "STARTUP-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let count = a.startup.as_ref()?.count;
        if count <= MANY_STARTUP_ENTRIES {
            return None;
        }
        Some(
            Finding::new(
                self.code(), self.version(), Category::Other, Severity::Low,
                "Many programs run at startup",
                format!("{count} programs are configured to launch at sign-in."),
            )
            .with_param("count", count),
        )
    }
}
