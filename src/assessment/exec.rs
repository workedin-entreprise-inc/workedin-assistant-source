// Dependency-ordered, parallel collector scheduler. Runs all *ready* collectors
// (deps satisfied) concurrently on tokio, deferring dependents until their inputs
// finish. Each collector's blocking work belongs inside spawn_blocking (in the
// collector); a panicking collector is isolated by tokio and simply yields no
// result — it never aborts the run.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use hbb_common::log;
use hbb_common::tokio::task::JoinSet;

use super::collector::{Collector, CollectorContext, CollectorFacts, CollectorId, CollectorOutput};
use super::error::CollectorStatus;
use super::progress::{ProgressEvent, ProgressListener};

/// One collector's outcome, ready to fold into the Assessment.
pub struct Ran {
    pub id: CollectorId,
    pub version: u16,
    pub status: CollectorStatus,
    pub error: Option<super::error::CollectorError>,
    pub started_at: u64,
    pub duration_ms: u32,
    pub facts: Option<CollectorFacts>,
}

pub async fn run(
    collectors: Vec<Arc<dyn Collector>>,
    ctx: &CollectorContext,
    listener: Arc<dyn ProgressListener>,
) -> Vec<Ran> {
    let mut done: HashSet<CollectorId> = HashSet::new();
    let mut pending = collectors;
    let mut results: Vec<Ran> = Vec::new();
    // Collectors that must NOT run concurrently with others (e.g. the bandwidth
    // speed test, whose timing would be skewed by neighbours). Held back from the
    // parallel waves and run alone, last. They must have no dependents (true today:
    // only the speed test is non-parallel-safe).
    let mut serial: Vec<Arc<dyn Collector>> = Vec::new();

    while !pending.is_empty() {
        // Split into collectors whose dependencies are all satisfied vs the rest.
        let (ready, not_ready): (Vec<_>, Vec<_>) = pending
            .into_iter()
            .partition(|c| c.dependencies().iter().all(|d| done.contains(d)));
        // If nothing is ready (missing/cyclic deps), force-run the remainder so we
        // never deadlock.
        let (wave, deferred) = if ready.is_empty() {
            (not_ready, Vec::new())
        } else {
            (ready, not_ready)
        };

        let mut set: JoinSet<Ran> = JoinSet::new();
        for c in wave {
            if !c.meta().parallel_safe {
                serial.push(c);
                continue;
            }
            set.spawn(run_one(c, ctx.clone(), listener.clone()));
        }

        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(ran) => {
                    done.insert(ran.id);
                    results.push(ran);
                }
                Err(e) => log::warn!("assessment collector task failed: {e}"),
            }
        }

        pending = deferred;
    }

    // Serial phase: non-parallel-safe collectors, one at a time with nothing else
    // running, so a measurement like the speed test isn't contended. Each runs via
    // its own JoinSet so a panic is isolated exactly as in the parallel waves and
    // never unwinds the run (dropping results already gathered).
    for c in serial {
        let mut set: JoinSet<Ran> = JoinSet::new();
        set.spawn(run_one(c, ctx.clone(), listener.clone()));
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(ran) => results.push(ran),
                Err(e) => log::warn!("assessment collector task failed: {e}"),
            }
        }
    }

    results
}

/// Run a single collector to a `Ran` outcome (timing, progress events, cancel and
/// panic-to-result handling). Shared by the parallel waves and the serial phase.
async fn run_one(
    c: Arc<dyn Collector>,
    ctx: CollectorContext,
    listener: Arc<dyn ProgressListener>,
) -> Ran {
    let meta = c.meta();
    listener.on_event(&ProgressEvent::CollectorStarted {
        id: meta.id,
        name: meta.name.to_string(),
    });
    let t = Instant::now();
    let (status, error, facts) = if ctx.cancel.is_cancelled() {
        (CollectorStatus::Skipped, None, None)
    } else {
        match c.collect(&ctx).await {
            CollectorOutput::Facts(f) => (CollectorStatus::Success, None, Some(f)),
            CollectorOutput::Partial(f, _) => (CollectorStatus::Partial, None, Some(f)),
            CollectorOutput::Unsupported(_) => (CollectorStatus::Unsupported, None, None),
            CollectorOutput::Failed(e) => (CollectorStatus::Failed, Some(e), None),
        }
    };
    let duration_ms = t.elapsed().as_millis() as u32;
    listener.on_event(&ProgressEvent::CollectorFinished {
        id: meta.id,
        status,
        duration_ms,
    });
    Ran {
        id: meta.id,
        version: meta.version,
        status,
        error,
        started_at: ctx.started_at,
        duration_ms,
        facts,
    }
}
