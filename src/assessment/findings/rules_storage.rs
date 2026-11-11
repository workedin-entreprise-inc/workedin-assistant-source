// Storage finding rules. Facts in → finding out; no OS access.

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(LowDiskSpace));
}

/// Below this free-space fraction a fixed volume is flagged.
const LOW_FREE_PERCENT: u8 = 10;

/// STR-001 — a fixed volume is critically low on free space.
pub struct LowDiskSpace;
impl FindingRule for LowDiskSpace {
    fn code(&self) -> &'static str { "STR-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let low: Vec<_> = a
            .storage
            .as_ref()?
            .volumes
            .iter()
            .filter(|v| v.percent_free < LOW_FREE_PERCENT)
            .collect();
        if low.is_empty() {
            return None;
        }
        let described: Vec<String> =
            low.iter().map(|v| format!("{} ({}% free)", v.letter, v.percent_free)).collect();
        Some(
            Finding::new(
                self.code(), self.version(), Category::Storage, Severity::Medium,
                "A drive is running low on space",
                format!("Low free space on: {}.", described.join(", ")),
            )
            .with_param(
                "volumes",
                low.iter()
                    .map(|v| serde_json::json!({ "letter": v.letter, "percent_free": v.percent_free }))
                    .collect::<Vec<_>>(),
            ),
        )
    }
}
