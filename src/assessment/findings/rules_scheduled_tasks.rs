// Scheduled-task finding rules. Facts in → finding out; no OS access.

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(PersistenceFromUserWritablePath));
}

/// Directories a standard (non-admin) user can write to — where auto-run
/// persistence commonly hides. A scheduled task launching from one of these is
/// anomalous and worth the expert's attention.
fn is_user_writable_path(command: &str) -> bool {
    let c = command.to_lowercase();
    c.contains(r"\temp\")
        || c.contains(r"\tmp\")
        || c.contains(r"\appdata\")
        || c.contains(r"\downloads\")
        || c.contains(r"\users\public")
        || c.contains(r"c:\programdata\")
}

/// TASK-001 — an enabled scheduled task runs an executable from a user-writable
/// location at logon or boot (the classic persistence pattern).
pub struct PersistenceFromUserWritablePath;
impl FindingRule for PersistenceFromUserWritablePath {
    fn code(&self) -> &'static str { "TASK-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let tasks = &a.scheduled_tasks.as_ref()?.non_system_tasks;
        let flagged: Vec<_> = tasks
            .iter()
            .filter(|t| t.enabled && (t.run_at_logon || t.run_at_boot))
            .filter(|t| t.command.as_deref().map(is_user_writable_path).unwrap_or(false))
            .collect();
        if flagged.is_empty() {
            return None;
        }
        let mut finding = Finding::new(
            self.code(), self.version(), Category::Other, Severity::High,
            "Scheduled task runs from a user-writable location",
            format!(
                "{} scheduled task(s) launch an executable from a user-writable path at logon or boot.",
                flagged.len()
            ),
        )
        .with_param("count", flagged.len());
        for t in flagged {
            let when = if t.run_at_boot { "boot" } else { "logon" };
            let cmd = t.command.as_deref().unwrap_or("");
            finding = finding.with_evidence(format!("{}{} [{when}]: {cmd}", t.path, t.name));
        }
        Some(finding)
    }
}
