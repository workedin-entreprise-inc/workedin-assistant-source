// EDR collector (WP-58) — detects endpoint detection & response agents from the
// services installed on the device, plus Microsoft Defender for Endpoint's
// onboarded state. Facts only: the EDR-001 rule decides that "no EDR" is a gap.
//
// An antivirus is NOT an EDR. Microsoft Defender's real-time protection is an AV;
// Defender for Endpoint (the "Sense" service) is an EDR, but only once the device
// is actually onboarded — the service ships stopped on every stock Windows.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;
use crate::assessment::facts::{EdrInformation, EdrProduct, Tri};

/// A known EDR product and the (lowercased) Windows service names that identify
/// it. A const table so adding a product is a one-line change. ALL entries are
/// used for detection; `verified` only records our confidence in the service
/// name — true = confirmed against a real install, false = from vendor docs and
/// not yet confirmed here. It is documentation for reviewers, never serialized
/// into the facts and intentionally not a gate on detection (we still want to
/// detect an unverified product; the flag flags it for later confirmation).
pub struct EdrSignature {
    pub product: &'static str,
    pub services: &'static [&'static str],
    pub verified: bool,
}

/// Microsoft Defender for Endpoint's service — handled specially (needs the
/// onboarded state), so it is deliberately NOT in [`EDR_SIGNATURES`].
pub const SENSE_SERVICE: &str = "sense";

/// The MDE onboarding state registry value: HKLM\{MDE_ONBOARDING_KEY}\OnboardingState,
/// 1 = onboarded. Readable without elevation. Lives in the 64-bit registry view;
/// the shipped assistant is x86_64 so HKLM\SOFTWARE reads hit it natively (a 32-bit
/// build would be redirected to WOW6432Node and miss it).
pub const MDE_ONBOARDING_KEY: &str = r"SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status";
pub const MDE_ONBOARDING_VALUE: &str = "OnboardingState";

/// Last line the service-enumeration script prints. Its presence proves the
/// PowerShell process ran to completion, so a crash/truncated read is reported as
/// `Unknown` rather than a false `Off` (win::run returns partial stdout on a
/// non-zero exit). The marker carries no `|`, so `parse_services` skips it.
pub const EDR_QUERY_SENTINEL: &str = "EDR-SVC-END";

/// Known EDR agents → their service names (lowercase). Consumer antivirus services
/// (e.g. Bitdefender's `bdservicehost`/`vsserv`, ESET's `ekrn`) are intentionally
/// absent — an AV is not an EDR; only the vendors' EDR/managed service names appear.
pub const EDR_SIGNATURES: &[EdrSignature] = &[
    // Verified against real installs / explicitly in the ticket.
    EdrSignature { product: "SentinelOne", services: &["sentinelagent"], verified: true },
    EdrSignature { product: "CrowdStrike Falcon", services: &["csfalconservice"], verified: true },
    // From vendor documentation — service names not yet confirmed on a live host.
    // Deliberately EDR-specific: pure antivirus scanner services (e.g. Trend's
    // `ntrtscan`, ESET's `ekrn`) are excluded so an AV-only install is never
    // mistaken for an EDR (that would wrongly silence EDR-001).
    EdrSignature { product: "Sophos Intercept X", services: &["sophosendpointdefense", "swi_service", "hmpalertsvc"], verified: false },
    EdrSignature { product: "Bitdefender GravityZone EDR", services: &["epsecurityservice", "epredline", "epintegrationservice"], verified: false },
    EdrSignature { product: "ESET Inspect", services: &["eeiagent", "einspectconnector"], verified: false },
    EdrSignature { product: "Trend Micro (Apex One / Deep Security)", services: &["ds_agent"], verified: false },
    EdrSignature { product: "Cortex XDR", services: &["cyserver", "cyveraservice"], verified: false },
];

pub struct EdrCollector;

#[async_trait]
impl Collector for EdrCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::Edr,
            name: "Endpoint Detection & Response",
            category: Category::Security,
            version: 1,
            dependencies: &[],
            requires_elevation: false, // service list + HKLM read both work unelevated
            est_ms: 400, // one PowerShell call to enumerate services + one registry read
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| {
                CollectorOutput::Failed(CollectorError::unexpected("edr collector task panicked"))
            })
    }
}

/// True when the service-enumeration output ran to completion — the sentinel is
/// its last meaningful line. Pure → unit-testable. A truncated/failed run (partial
/// stdout without the sentinel) returns false, so detection reports `Unknown`.
pub fn service_query_complete(out: &str) -> bool {
    out.lines().any(|l| l.trim() == EDR_QUERY_SENTINEL)
}

/// Parse `Name|True` / `Name|False` lines (one service each) into lowercased
/// (name, running) pairs. Pure → unit-testable on any OS. Blank/short lines skip.
pub fn parse_services(out: &str) -> Vec<(String, bool)> {
    out.lines()
        .filter_map(|line| {
            let line = line.trim();
            let (name, status) = line.rsplit_once('|')?;
            let name = name.trim();
            if name.is_empty() {
                return None;
            }
            Some((name.to_ascii_lowercase(), status.trim().eq_ignore_ascii_case("true")))
        })
        .collect()
}

/// Decide the EDR posture from the service inventory and MDE onboarding state.
/// Pure → unit-testable.
///
/// - `services_query_ok = false` (the enumeration failed) → `Tri::Unknown`, never
///   a false "off".
/// - A product whose service is present is listed; `running` is true if any of its
///   services is running.
/// - Microsoft Defender for Endpoint is listed ONLY when onboarded
///   (`mde_onboarding_state == Some(1)`); its `running` follows the Sense service.
/// - `edr_present` is `On` iff at least one listed product is running, else `Off`.
pub fn classify_edr(
    services: &[(String, bool)],
    mde_onboarding_state: Option<u32>,
    services_query_ok: bool,
) -> EdrInformation {
    if !services_query_ok {
        return EdrInformation { edr_present: Tri::Unknown, edr_products: Vec::new() };
    }

    let service_running = |name: &str| -> Option<bool> {
        services.iter().find(|(n, _)| n == name).map(|(_, r)| *r)
    };

    let mut products: Vec<EdrProduct> = Vec::new();
    for sig in EDR_SIGNATURES {
        let present: Vec<bool> = sig.services.iter().filter_map(|s| service_running(s)).collect();
        if present.is_empty() {
            continue; // not installed
        }
        let running = present.iter().any(|&r| r);
        if !products.iter().any(|p| p.name == sig.product) {
            products.push(EdrProduct { name: sig.product.to_string(), running });
        }
    }

    // Microsoft Defender for Endpoint: only an EDR once onboarded.
    if mde_onboarding_state == Some(1) {
        let running = service_running(SENSE_SERVICE).unwrap_or(false);
        products.push(EdrProduct {
            name: "Microsoft Defender for Endpoint".to_string(),
            running,
        });
    }

    let edr_present = if products.iter().any(|p| p.running) { Tri::On } else { Tri::Off };
    EdrInformation { edr_present, edr_products: products }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::platform::win;

    // One call: every service as `Name|<running>` so a stopped agent is told apart
    // from a running one. The trailing sentinel marks a complete run.
    let out = win::run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-Service -ErrorAction SilentlyContinue | \
             ForEach-Object { '{0}|{1}' -f $_.Name, ($_.Status -eq 'Running') }; \
             'EDR-SVC-END'",
        ],
    );
    // Only trust the result if the sentinel is present (the process finished);
    // partial stdout from a failed/truncated run → Unknown, not a false Off.
    let services_query_ok = out.as_deref().map(service_query_complete).unwrap_or(false);
    let services = parse_services(out.as_deref().unwrap_or(""));

    let mde_onboarding_state = win::reg_u32(MDE_ONBOARDING_KEY, MDE_ONBOARDING_VALUE);

    let info = classify_edr(&services, mde_onboarding_state, services_query_ok);
    CollectorOutput::Facts(CollectorFacts::Edr(info))
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("EDR collector is Windows-only in V1".to_owned())
}
