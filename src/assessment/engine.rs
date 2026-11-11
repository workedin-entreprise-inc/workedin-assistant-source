// The AssessmentEngine: runs a profile's collectors (dependency-ordered, in
// parallel), folds their facts into the aggregate, evaluates findings, and builds
// the immutable Assessment — streaming lifecycle/progress events. It is HTTP-free
// and platform-agnostic; collectors do the OS work, rules do the judgement.

use std::sync::Arc;
use std::time::Instant;

use uuid::Uuid;

pub use super::collector::Cancel;
use super::collector::{CollectorContext, CollectorFacts, CollectorResult};
use super::exec;
use super::facts::DeviceSnapshot;
use super::findings::engine::FindingsEngine;
use super::profile::AssessmentProfile;
use super::progress::{AssessmentState, ProgressEvent, ProgressListener};
use super::registry::CollectorRegistry;
use super::report::{
    Assessment, AssessmentManifest, AssessmentMetadata, AssessmentStatistics, AssessmentSummary,
    CollectorCounts, SecurityStatus, SeverityCounts, ASSESSMENT_VERSION, SCHEMA_VERSION,
};

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct AssessmentEngine;

impl AssessmentEngine {
    /// Run `profile` and return the immutable Assessment. `listener` receives
    /// progress; `device_uid` ties the report to the durable Device; `cancel` is
    /// the cooperative cancellation handle (collectors poll it; the scheduler
    /// stops launching new waves once it is flipped).
    pub async fn run(
        profile: AssessmentProfile,
        device_uid: String,
        listener: Arc<dyn ProgressListener>,
        cancel: Cancel,
        links: super::report::AssessmentLinks,
    ) -> Assessment {
        let started_at = now_secs();
        let t0 = Instant::now();

        let collectors = CollectorRegistry::built().select(&profile.collectors);
        listener.on_event(&ProgressEvent::Started {
            profile_id: profile.id.clone(),
            profile_version: profile.version,
            total_collectors: collectors.len() as u32,
        });
        listener.on_event(&ProgressEvent::State {
            state: AssessmentState::Collecting,
        });

        let ctx = CollectorContext {
            cancel,
            started_at,
            elevated: super::platform::is_elevated(),
            speed_test_server: links.speed_test_server.clone(),
        };

        let ran = exec::run(collectors, &ctx, listener.clone()).await;

        // Fold collector outputs into per-collector results + typed facts.
        let collector_results: Vec<CollectorResult> = ran
            .iter()
            .map(|r| CollectorResult {
                id: r.id,
                version: r.version,
                status: r.status,
                error: r.error.clone(),
                started_at: r.started_at,
                duration_ms: r.duration_ms,
            })
            .collect();

        let mut device = DeviceSnapshot::default();
        let mut os = None;
        let mut security = None;
        let mut updates = None;
        let mut storage = None;
        let mut remote_access = None;
        let mut open_ports = None;
        let mut startup = None;
        let mut accounts = None;
        let mut installed_apps = None;
        let mut services = None;
        let mut shares = None;
        let mut certificates = None;
        let mut scheduled_tasks = None;
        let mut network_devices = None;
        let mut edr = None;
        let mut wifi = None;
        let mut speed_test = None;
        for r in ran {
            match r.facts {
                Some(CollectorFacts::Device(d)) => device = d,
                Some(CollectorFacts::Os(o)) => os = Some(o),
                Some(CollectorFacts::Security(s)) => security = Some(s),
                Some(CollectorFacts::Updates(u)) => updates = Some(u),
                Some(CollectorFacts::Storage(s)) => storage = Some(s),
                Some(CollectorFacts::RemoteAccess(r)) => remote_access = Some(r),
                Some(CollectorFacts::OpenPorts(p)) => open_ports = Some(p),
                Some(CollectorFacts::Startup(s)) => startup = Some(s),
                Some(CollectorFacts::Accounts(a)) => accounts = Some(a),
                Some(CollectorFacts::InstalledApps(a)) => installed_apps = Some(a),
                Some(CollectorFacts::Services(s)) => services = Some(s),
                Some(CollectorFacts::Shares(s)) => shares = Some(s),
                Some(CollectorFacts::Certificates(c)) => certificates = Some(c),
                Some(CollectorFacts::ScheduledTasks(s)) => scheduled_tasks = Some(s),
                Some(CollectorFacts::NetworkDevices(f)) => network_devices = Some(f),
                Some(CollectorFacts::Edr(e)) => edr = Some(e),
                Some(CollectorFacts::Wifi(w)) => wifi = Some(w),
                Some(CollectorFacts::SpeedTest(s)) => speed_test = Some(s),
                None => {}
            }
        }

        // Assemble a facts-populated Assessment for the rules to read.
        listener.on_event(&ProgressEvent::State {
            state: AssessmentState::Evaluating,
        });
        let mut assessment = Assessment {
            manifest: AssessmentManifest {
                profile: profile.id.clone(),
                profile_version: profile.version,
                collectors: profile.collectors.clone(),
            },
            metadata: AssessmentMetadata {
                assessment_uid: Uuid::new_v4().to_string(),
                device_uid,
                schema_version: SCHEMA_VERSION,
                assessment_version: ASSESSMENT_VERSION,
                assistant_version: env!("CARGO_PKG_VERSION").to_owned(),
                service_request_id: links.service_request_id,
                mission_id: links.mission_id,
                started_at,
                completed_at: 0,
                duration_ms: 0,
            },
            device,
            os,
            security,
            updates,
            storage,
            remote_access,
            open_ports,
            startup,
            accounts,
            installed_apps,
            services,
            shares,
            certificates,
            scheduled_tasks,
            network_devices,
            edr,
            wifi,
            speed_test,
            collector_results,
            findings: Vec::new(),
            summary: AssessmentSummary {
                status: SecurityStatus::Healthy,
                counts: SeverityCounts::default(),
                collectors: CollectorCounts::default(),
            },
            statistics: AssessmentStatistics::default(),
            errors: Vec::new(),
            warnings: Vec::new(),
        };

        let findings = FindingsEngine::with_codes(&profile.rule_codes).evaluate(&assessment);
        listener.on_event(&ProgressEvent::FindingsGenerated {
            count: findings.len() as u32,
        });

        // Build the final summary/statistics.
        listener.on_event(&ProgressEvent::State {
            state: AssessmentState::BuildingReport,
        });
        let counts = SeverityCounts::tally(&findings);
        let status = counts.status();
        let collectors_run = assessment.collector_results.len() as u32;
        let collector_counts = CollectorCounts::tally(&assessment.collector_results);
        let total_ms = t0.elapsed().as_millis() as u32;

        assessment.findings = findings;
        assessment.summary = AssessmentSummary {
            status,
            counts,
            collectors: collector_counts,
        };
        assessment.metadata.completed_at = now_secs();
        assessment.metadata.duration_ms = total_ms;
        assessment.statistics = AssessmentStatistics {
            total_ms,
            collectors_run,
        };

        listener.on_event(&ProgressEvent::State {
            state: AssessmentState::Completed,
        });
        listener.on_event(&ProgressEvent::Completed { status, counts });

        assessment
    }
}
