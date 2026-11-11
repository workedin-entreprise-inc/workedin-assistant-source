//! Workedin Assessment Engine.
//!
//! Inspects the local Windows computer for a given **profile** and produces an
//! immutable, self-contained, serializable [`report::Assessment`] — streaming
//! progress. Collectors gather facts only; the findings engine judges them;
//! neither talks to the platform/AI. The engine is HTTP-free: it emits a
//! completed event for an out-of-engine Outbox to deliver.
//!
//! ```ignore
//! let listener = std::sync::Arc::new(progress::NullListener);
//! let profile = profile::AssessmentProfile::by_id("quick");
//! let report = engine::AssessmentEngine::run(profile, device_uid, listener).await;
//! let json = report.to_json();
//! ```

pub mod collector;
pub mod collectors;
pub mod engine;
pub mod error;
pub mod exec;
pub mod facts;
pub mod findings;
pub mod platform;
pub mod profile;
pub mod progress;
pub mod registry;
pub mod report;
pub mod stream;

#[cfg(test)]
mod tests;

use std::sync::Arc;

pub use collector::Cancel;
pub use engine::AssessmentEngine;
pub use profile::AssessmentProfile;
pub use progress::{NullListener, ProgressEvent, ProgressListener};
pub use report::Assessment;

/// Convenience entry point: run a profile (by id) and return the report. Uses a
/// throwaway cancellation handle (the caller cannot cancel). For a cancellable
/// run, drive [`AssessmentEngine::run`] with your own [`engine::Cancel`].
pub async fn run(profile_id: &str, device_uid: String, listener: Arc<dyn ProgressListener>) -> Assessment {
    AssessmentEngine::run(
        AssessmentProfile::by_id(profile_id),
        device_uid,
        listener,
        engine::Cancel::new(),
        report::AssessmentLinks::default(),
    )
    .await
}

/// Run a profile and return the serialized JSON report (blocking-free helper for
/// the FFI facade; `{}` on failure).
pub async fn run_json(profile_id: &str, device_uid: String, listener: Arc<dyn ProgressListener>) -> String {
    run(profile_id, device_uid, listener).await.to_json()
}
