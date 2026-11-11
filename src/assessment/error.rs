// Per-collector status + structured error. A collector never aborts the run —
// it reports one of these statuses and the engine records it in the report.

use serde::Serialize;

/// Outcome of a single collector. `Unsupported` (e.g. BitLocker on Home, no TPM,
/// Server SKU, a future non-Windows host) is a first-class status, NOT a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CollectorStatus {
    Success,
    Partial,
    Failed,
    Skipped,
    Unsupported,
}

/// Why a collector could not produce facts (only meaningful for `Failed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorKind {
    Denied,
    NotFound,
    Timeout,
    Parse,
    Unexpected,
}

#[derive(Debug, Clone, Serialize)]
pub struct CollectorError {
    pub kind: ErrorKind,
    pub message: String,
}

impl CollectorError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }
    pub fn denied(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Denied, message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, message)
    }
    pub fn parse(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Parse, message)
    }
    pub fn unexpected(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unexpected, message)
    }
}
