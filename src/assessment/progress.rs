// Progress events streamed to the UI during a run, plus the in-process completion
// event the Outbox subscribes to (the engine itself stays HTTP-free).

use serde::Serialize;

use super::collector::CollectorId;
use super::error::CollectorStatus;
use super::report::{Assessment, SecurityStatus, SeverityCounts};

/// Engine lifecycle phase. The assessment is DONE at `Completed`; uploading is a
/// separate concern owned by the Outbox and never part of the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssessmentState {
    Created,
    Collecting,
    Evaluating,
    BuildingReport,
    Completed,
}

/// Streamed to the Flutter UI (serialized to JSON over a StreamSink). No score.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum ProgressEvent {
    Started {
        profile_id: String,
        profile_version: u16,
        total_collectors: u32,
    },
    State {
        state: AssessmentState,
    },
    CollectorStarted {
        id: CollectorId,
        name: String,
    },
    CollectorFinished {
        id: CollectorId,
        status: CollectorStatus,
        duration_ms: u32,
    },
    FindingsGenerated {
        count: u32,
    },
    Completed {
        status: SecurityStatus,
        counts: SeverityCounts,
    },
    Failed {
        message: String,
    },
}

impl ProgressEvent {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }
}

/// Sink for progress. The FFI adapter forwards events onto a Dart StreamSink; a
/// no-op listener is used in tests / headless runs.
pub trait ProgressListener: Send + Sync {
    fn on_event(&self, ev: &ProgressEvent);
}

/// A listener that drops every event.
pub struct NullListener;
impl ProgressListener for NullListener {
    fn on_event(&self, _ev: &ProgressEvent) {}
}

/// Emitted once the immutable snapshot is built. NOT a `ProgressEvent`, NOT part
/// of the report — the Outbox subscribes to deliver it (engine has no HTTP).
pub struct AssessmentCompletedEvent(pub Assessment);
