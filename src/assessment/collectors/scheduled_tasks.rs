// Scheduled Tasks collector — the third autorun surface (after Run keys and the
// Startup folder). Enumerates Task Scheduler entries via PowerShell and keeps the
// ones whose action runs from outside the Windows/Program Files system directories
// — the set worth an analyst's attention. Facts only; the rule judges.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;
use crate::assessment::facts::ScheduledTaskItem;

/// Bound the retained inventory so a heavily-loaded host can't produce an unbounded
/// report. Total still reflects every task.
const MAX_TASKS: usize = 200;

pub struct ScheduledTasksCollector;

#[async_trait]
impl Collector for ScheduledTasksCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::ScheduledTasks,
            name: "Scheduled Tasks",
            category: Category::Other,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 600,
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| {
                CollectorOutput::Failed(CollectorError::unexpected("scheduled-tasks collector task panicked"))
            })
    }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::platform::win;

    // Emit one row per task: name, folder, state, first executable action, and the
    // CIM class name of each trigger (so we can flag logon/boot persistence).
    let out = win::run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-ScheduledTask | ForEach-Object { $t = $_; \
             $exec = ($t.Actions | Where-Object { $_.Execute } | Select-Object -First 1).Execute; \
             $trig = @($t.Triggers | ForEach-Object { try { $_.CimClass.CimClassName } catch { '' } }); \
             [pscustomobject]@{ name = $t.TaskName; path = $t.TaskPath; state = [string]$t.State; \
             execute = $exec; triggers = $trig } } | ConvertTo-Json -Compress -Depth 3",
        ],
    );

    let Some(json) = out else {
        return CollectorOutput::Failed(CollectorError::unexpected(
            "Get-ScheduledTask could not be run",
        ));
    };

    CollectorOutput::Facts(CollectorFacts::ScheduledTasks(build_scheduled_tasks(&json)))
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Scheduled Tasks collector is Windows-only in V1".to_owned())
}

/// True when a task action's executable lives under a Windows/Program Files system
/// directory (or the equivalent env-var form). Such tasks are the OS/vendor baseline
/// and are dropped from the retained inventory. Pure → unit-testable.
pub fn is_system_path(command: &str) -> bool {
    let c = command.trim().trim_start_matches('"').to_lowercase();
    c.starts_with(r"c:\windows")
        || c.starts_with(r"c:\program files")
        || c.starts_with("%windir%")
        || c.starts_with("%systemroot%")
        || c.starts_with("%programfiles%")
        || c.starts_with(r"\windows\")
        || c.starts_with("system32")
}

/// Parse the `ConvertTo-Json` output into the typed inventory: a total count plus
/// the enabled, non-system tasks (action outside Windows/Program Files). Handles the
/// single-object and array JSON shapes. Pure → unit-testable.
pub fn build_scheduled_tasks(json: &str) -> crate::assessment::facts::ScheduledTasksInformation {
    use crate::assessment::facts::ScheduledTasksInformation;

    let trimmed = json.trim();
    let value: serde_json::Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => return ScheduledTasksInformation::default(),
    };
    let rows: Vec<&serde_json::Value> = match &value {
        serde_json::Value::Array(a) => a.iter().collect(),
        serde_json::Value::Object(_) => vec![&value],
        _ => return ScheduledTasksInformation::default(),
    };

    let total = rows.len() as u32;
    let mut non_system_tasks = Vec::new();
    for v in rows {
        let command = v.get("execute").and_then(|x| x.as_str()).filter(|s| !s.is_empty());
        // No executable action (COM-handler tasks) or a system-path action → not retained.
        let Some(cmd) = command else { continue };
        if is_system_path(cmd) {
            continue;
        }
        let triggers = trigger_classes(v.get("triggers"));
        non_system_tasks.push(ScheduledTaskItem {
            name: v.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            path: v.get("path").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            command: Some(cmd.to_string()),
            enabled: v
                .get("state")
                .and_then(|x| x.as_str())
                .map(|s| !s.eq_ignore_ascii_case("Disabled"))
                .unwrap_or(true),
            run_at_logon: triggers.iter().any(|t| t.contains("logon")),
            run_at_boot: triggers.iter().any(|t| t.contains("boot")),
        });
        if non_system_tasks.len() >= MAX_TASKS {
            break;
        }
    }

    ScheduledTasksInformation {
        total,
        non_system_tasks,
    }
}

/// Lowercased trigger CIM class names from the JSON `triggers` field, tolerating the
/// scalar-string shape PowerShell emits when a task has a single trigger.
fn trigger_classes(v: Option<&serde_json::Value>) -> Vec<String> {
    match v {
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str())
            .map(|s| s.to_lowercase())
            .collect(),
        Some(serde_json::Value::String(s)) => vec![s.to_lowercase()],
        _ => Vec::new(),
    }
}
