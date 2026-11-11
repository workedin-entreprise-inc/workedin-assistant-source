// FFI-facing glue for the assessment engine: a blocking runner (own runtime, so
// the sync FFI worker is never blocked on the async engine), a process-wide
// cancel registry, and a legacy facade that maps an `Assessment` into the exact
// `SecurityDiagnostic` JSON the existing "Security Diagnostic" screen consumes.
//
// This module is the one place in `assessment/` that may reference other Workedin
// modules (`crate::diagnostic` for the legacy shape). The engine/collectors/rules
// stay self-contained and platform-agnostic.

use std::sync::{Arc, Mutex};

use hbb_common::tokio;

use super::progress::ProgressListener;
use super::report::Assessment;
use super::{AssessmentEngine, AssessmentProfile, Cancel, NullListener};

// Process-wide handle to the in-flight assessment's cancel flag. V1 runs one
// assessment at a time; starting a new run replaces the handle.
static CURRENT: Mutex<Option<Cancel>> = Mutex::new(None);

fn set_current(c: Option<Cancel>) {
    if let Ok(mut g) = CURRENT.lock() {
        *g = c;
    }
}

/// Flip the in-flight assessment's cancel flag, if any. No-op when idle.
pub fn cancel_current() {
    if let Ok(g) = CURRENT.lock() {
        if let Some(c) = g.as_ref() {
            c.cancel();
        }
    }
}

/// The stable device identity tying every report to the durable platform Device.
/// Delegates to the persistent `deviceUid` in `workedin/` (generated once, never
/// regenerated — unlike the RustDesk peer id).
pub fn local_device_uid() -> String {
    crate::workedin::device_uid()
}

fn build_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("assessment: failed to build tokio runtime")
}

/// Run a profile to completion on a dedicated runtime (blocks the calling
/// thread). Registers the cancel handle for the duration so [`cancel_current`]
/// can interrupt it, then returns the immutable report.
pub fn run_blocking(
    profile_id: &str,
    device_uid: String,
    listener: Arc<dyn ProgressListener>,
    links: super::report::AssessmentLinks,
) -> Assessment {
    // No self-update while a scan (or its speed test) runs (WP-83).
    let _busy = crate::workedin::activity::scan();
    let cancel = Cancel::new();
    set_current(Some(cancel.clone()));
    let profile = AssessmentProfile::by_id(profile_id);
    let result = build_runtime()
        .block_on(AssessmentEngine::run(profile, device_uid, listener, cancel, links));
    set_current(None);
    result
}

/// Run the `quick` profile and map the result into the legacy `SecurityDiagnostic`
/// JSON the existing Flutter screen consumes — making
/// `workedin_run_security_diagnostic` a thin facade over the engine with no
/// change to the UI contract.
pub fn run_legacy_diagnostic_json() -> String {
    let a = run_blocking(
        "quick",
        local_device_uid(),
        Arc::new(NullListener),
        super::report::AssessmentLinks::default(),
    );
    legacy_diagnostic_json(&a)
}

/// Pure mapping of an `Assessment` into the legacy `SecurityDiagnostic` JSON.
/// Separated from [`run_legacy_diagnostic_json`] so it is unit-testable without
/// running the engine.
pub fn legacy_diagnostic_json(a: &Assessment) -> String {
    legacy::to_json(a)
}

// --- legacy SecurityDiagnostic mapping ------------------------------------

mod legacy {
    use super::super::facts::{BitlockerState, EolStatus, Tri};
    use super::super::report::Assessment;
    use crate::diagnostic::{Check, SecurityDiagnostic};

    pub fn to_json(a: &Assessment) -> String {
        serde_json::to_string(&map(a)).unwrap_or_else(|_| "{}".to_owned())
    }

    fn check(id: &str, label: &str, status: &str, detail: String) -> Check {
        Check {
            id: id.to_owned(),
            label: label.to_owned(),
            status: status.to_owned(),
            detail,
        }
    }

    fn tri_check(id: &str, label: &str, t: Tri, on: &str, off: &str) -> Check {
        match t {
            Tri::On => check(id, label, "ok", on.to_owned()),
            Tri::Off => check(id, label, "fail", off.to_owned()),
            Tri::Unknown => check(id, label, "unknown", format!("{label} could not be determined")),
        }
    }

    fn map(a: &Assessment) -> SecurityDiagnostic {
        let mut checks = Vec::new();

        // Operating system — EOL drives the status (Unknown stays "ok", matching
        // the old behavior of never failing the OS row on a read miss).
        checks.push(match &a.os {
            Some(os) => {
                let status = match os.eol_status {
                    EolStatus::Supported | EolStatus::Unknown => "ok",
                    EolStatus::ApproachingEol => "warn",
                    EolStatus::EndOfLife => "fail",
                };
                check(
                    "os_version",
                    "Operating system",
                    status,
                    format!("{} (build {})", os.product_name, os.build),
                )
            }
            None => check(
                "os_version",
                "Operating system",
                "unknown",
                "Could not read OS version".to_owned(),
            ),
        });

        if let Some(s) = &a.security {
            // Firewall — fail if any known profile is disabled.
            let mut disabled = Vec::new();
            let mut known = 0;
            for (v, name) in [
                (s.firewall.domain, "Domain"),
                (s.firewall.private, "Private"),
                (s.firewall.public, "Public"),
            ] {
                if let Some(on) = v {
                    known += 1;
                    if !on {
                        disabled.push(name);
                    }
                }
            }
            checks.push(if known == 0 {
                check("firewall", "Firewall", "unknown", "Could not read firewall state".to_owned())
            } else if disabled.is_empty() {
                check("firewall", "Firewall", "ok", "Enabled on all profiles".to_owned())
            } else {
                check("firewall", "Firewall", "fail", format!("Disabled on: {}", disabled.join(", ")))
            });

            checks.push(tri_check(
                "antivirus",
                "Antivirus (real-time)",
                s.defender_realtime,
                "Defender real-time protection on",
                "Defender real-time protection off",
            ));
            checks.push(tri_check(
                "uac",
                "User Account Control",
                s.uac_enabled,
                "UAC enabled",
                "UAC disabled",
            ));
            checks.push(tri_check(
                "smartscreen",
                "SmartScreen",
                s.smartscreen,
                "SmartScreen enabled",
                "SmartScreen off",
            ));
            checks.push(tri_check(
                "secure_boot",
                "Secure Boot",
                s.secure_boot,
                "Secure Boot enabled",
                "Secure Boot off",
            ));

            // Disk encryption (BitLocker, system volume).
            checks.push(match s.bitlocker_system_volume {
                BitlockerState::On => check(
                    "disk_encryption",
                    "Disk encryption",
                    "ok",
                    "BitLocker protection on (C:)".to_owned(),
                ),
                BitlockerState::Off => check(
                    "disk_encryption",
                    "Disk encryption",
                    "fail",
                    "BitLocker off (C:)".to_owned(),
                ),
                BitlockerState::Unsupported => check(
                    "disk_encryption",
                    "Disk encryption",
                    "unknown",
                    "BitLocker not applicable on this volume".to_owned(),
                ),
                BitlockerState::Unknown => check(
                    "disk_encryption",
                    "Disk encryption",
                    "unknown",
                    "Could not query BitLocker (may require administrator)".to_owned(),
                ),
            });
        }

        let mut d = SecurityDiagnostic {
            os: std::env::consts::OS.to_owned(),
            hostname: a.device.hostname.clone(),
            checks,
            ok: 0,
            warn: 0,
            fail: 0,
            unknown: 0,
        };
        for c in &d.checks {
            match c.status.as_str() {
                "ok" => d.ok += 1,
                "warn" => d.warn += 1,
                "fail" => d.fail += 1,
                _ => d.unknown += 1,
            }
        }
        d
    }
}
