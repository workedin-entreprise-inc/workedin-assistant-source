// The Findings seam: pure judgement. A rule reads the (facts-populated)
// Assessment and returns an optional Finding. Rules never scan the OS, never
// mutate, and own a STABLE `code` (e.g. "FW-001") that keys i18n and
// cross-assessment diff. Severity lives ONLY here. Findings are objective — no
// advice: recommendations are the expert's job (delivered in the mission).

pub mod engine;
pub mod registry;
pub mod rules_accounts;
pub mod rules_certificates;
pub mod rules_edr;
pub mod rules_network;
pub mod rules_os;
pub mod rules_ports;
pub mod rules_remote_access;
pub mod rules_scheduled_tasks;
pub mod rules_security;
pub mod rules_services;
pub mod rules_shares;
pub mod rules_startup;
pub mod rules_storage;
pub mod rules_updates;
pub mod rules_wifi;

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use super::collector::Category;
use super::report::Assessment;

/// Lowest → highest. `Ord` lets us sort findings by severity for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// STABLE identifier (never changes for a rule). i18n + diff key.
    pub code: &'static str,
    pub rule_version: u16,
    pub title: String,
    pub severity: Severity,
    pub category: Category,
    /// Objective description of what was detected — never advice. Recommendations
    /// are the expert's job (delivered in the mission), not the assistant's.
    pub detail: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    /// The values `detail` states (a count, a number of days, a product name…), keyed by name, so
    /// the platform can say the same thing in another language without parsing English (WP-100).
    /// `variant` names which of a rule's wordings applies when it has several.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<&'static str, Value>,
}

impl Finding {
    pub fn new(
        code: &'static str,
        rule_version: u16,
        category: Category,
        severity: Severity,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            code,
            rule_version,
            title: title.into(),
            severity,
            category,
            detail: detail.into(),
            evidence: Vec::new(),
            params: BTreeMap::new(),
        }
    }
    pub fn with_evidence(mut self, e: impl Into<String>) -> Self {
        self.evidence.push(e.into());
        self
    }
    /// A value `detail` states, for translation (see `params`).
    pub fn with_param(mut self, name: &'static str, value: impl Into<Value>) -> Self {
        self.params.insert(name, value.into());
        self
    }
}

/// A pure rule: `&Assessment` (facts populated) → an optional `Finding`.
pub trait FindingRule: Send + Sync {
    fn code(&self) -> &'static str;
    fn version(&self) -> u16;
    fn evaluate(&self, a: &Assessment) -> Option<Finding>;
}
