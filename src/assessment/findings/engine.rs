// Pure evaluation: run the (profile-selected) rules over a facts-populated
// Assessment and return findings, highest severity first. Never scans the OS.

use super::registry::all_rules;
use super::{Finding, FindingRule};
use crate::assessment::report::Assessment;

pub struct FindingsEngine {
    rules: Vec<Box<dyn FindingRule>>,
}

impl FindingsEngine {
    /// All registered rules.
    pub fn new() -> Self {
        Self { rules: all_rules() }
    }

    /// Only rules whose `code` is in `codes` (empty `codes` = all).
    pub fn with_codes(codes: &[&str]) -> Self {
        let rules = all_rules()
            .into_iter()
            .filter(|r| codes.is_empty() || codes.contains(&r.code()))
            .collect();
        Self { rules }
    }

    pub fn evaluate(&self, a: &Assessment) -> Vec<Finding> {
        let mut out: Vec<Finding> = self.rules.iter().filter_map(|r| r.evaluate(a)).collect();
        out.sort_by(|x, y| y.severity.cmp(&x.severity)); // highest severity first
        out
    }
}

impl Default for FindingsEngine {
    fn default() -> Self {
        Self::new()
    }
}
