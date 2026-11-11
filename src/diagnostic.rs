// Legacy Security Diagnostic data shape.
//
// The original inline Windows checks (registry + `powershell`/`manage-bde`
// shell-outs) have been retired in favor of the Assessment Engine
// (`crate::assessment`). What remains here is just the legacy `SecurityDiagnostic`
// JSON DTO: the Assessment Engine facade (`assessment::stream`) maps an
// `Assessment` back onto this shape so the existing `workedin_run_security_diagnostic`
// FFI + the SECURITY_DIAGNOSTIC documentation filing keep their contract while the
// engine does the actual collection.

use serde::Serialize;

/// Status of a single check. `ok` = healthy, `warn` = attention advised,
/// `fail` = insecure, `unknown` = could not determine.
#[derive(Serialize, Clone)]
pub struct Check {
    pub id: String,
    pub label: String,
    pub status: String,
    pub detail: String,
}

/// The flat diagnostic document consumed by the legacy UI + documentation upload.
#[derive(Serialize)]
pub struct SecurityDiagnostic {
    pub os: String,
    pub hostname: String,
    pub checks: Vec<Check>,
    pub ok: usize,
    pub warn: usize,
    pub fail: usize,
    pub unknown: usize,
}
