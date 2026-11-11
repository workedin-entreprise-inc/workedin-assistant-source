// Startup collector — autorun entries from the HKLM/HKCU Run keys and the
// per-user and all-users Startup folders. Facts only (count + entries); whether
// "too many" is a concern is the rules' call.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;

pub struct StartupCollector;

#[async_trait]
impl Collector for StartupCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::Startup,
            name: "Startup Applications",
            category: Category::Other,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 80,
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| {
                CollectorOutput::Failed(CollectorError::unexpected("startup collector task panicked"))
            })
    }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::facts::{StartupEntry, StartupInformation};
    use crate::assessment::platform::win::{self, Hive};

    const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    const RUN_WOW: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";

    let mut entries = Vec::new();

    let mut push_run = |hive: Hive, path: &str, label: &str| {
        for (name, command) in win::reg_enum_values(hive, path) {
            entries.push(StartupEntry {
                name,
                command,
                location: label.to_owned(),
            });
        }
    };
    push_run(Hive::Hklm, RUN, "HKLM Run");
    push_run(Hive::Hklm, RUN_WOW, "HKLM Run (WOW6432)");
    push_run(Hive::Hkcu, RUN, "HKCU Run");

    // Startup folders (per-user + all-users): each shortcut/script is an entry.
    for (var, label) in [
        ("APPDATA", "Startup folder (user)"),
        ("ProgramData", "Startup folder (all users)"),
    ] {
        if let Ok(base) = std::env::var(var) {
            let dir =
                std::path::Path::new(&base).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for e in rd.flatten() {
                    let path = e.path();
                    let fname = e.file_name().to_string_lossy().to_string();
                    // Skip the folder's own desktop.ini bookkeeping file.
                    if fname.eq_ignore_ascii_case("desktop.ini") {
                        continue;
                    }
                    entries.push(StartupEntry {
                        name: fname,
                        command: path.to_string_lossy().to_string(),
                        location: label.to_owned(),
                    });
                }
            }
        }
    }

    let count = entries.len() as u32;
    CollectorOutput::Facts(CollectorFacts::Startup(StartupInformation { entries, count }))
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Startup collector is Windows-only in V1".to_owned())
}
