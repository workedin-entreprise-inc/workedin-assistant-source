// Windows Update finding rules. Facts in → finding out; no OS access. Inputs that
// are absent simply yield no finding.

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(AutoUpdatesDisabled));
    v.push(Box::new(UpdateRebootPending));
    v.push(Box::new(StalePatching));
}

/// Flag patching as stale after this many days without a successful install.
const PATCH_STALE_DAYS: u32 = 30;

/// UPD-003 — the machine hasn't successfully installed updates recently.
pub struct StalePatching;
impl FindingRule for StalePatching {
    fn code(&self) -> &'static str { "UPD-003" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let days = a.updates.as_ref()?.last_install_age_days?;
        if days < PATCH_STALE_DAYS {
            return None;
        }
        Some(Finding::new(
            self.code(), self.version(), Category::Updates, Severity::High,
            "Security updates are out of date",
            format!("The last successful update install was {days} days ago."),
        )
        .with_param("days", days))
    }
}

/// UPD-001 — automatic updates are turned off (AUOptions = 1).
pub struct AutoUpdatesDisabled;
impl FindingRule for AutoUpdatesDisabled {
    fn code(&self) -> &'static str { "UPD-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        if a.updates.as_ref()?.au_option? != 1 {
            return None;
        }
        Some(
            Finding::new(
                self.code(), self.version(), Category::Updates, Severity::High,
                "Automatic updates are disabled",
                "Windows Update is set to never check for or install updates.".to_string(),
            ),
        )
    }
}

/// UPD-002 — a reboot is pending to finish installing updates.
pub struct UpdateRebootPending;
impl FindingRule for UpdateRebootPending {
    fn code(&self) -> &'static str { "UPD-002" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        if !a.updates.as_ref()?.pending_reboot {
            return None;
        }
        Some(
            Finding::new(
                self.code(), self.version(), Category::Updates, Severity::Low,
                "A restart is needed to finish updates",
                "Updates are installed but a reboot is required to complete them.".to_string(),
            ),
        )
    }
}
