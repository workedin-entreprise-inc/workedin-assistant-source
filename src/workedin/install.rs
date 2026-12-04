// Silent managed-security agent install (WP-78).
//
// When the owner chooses to protect a computer (from the web Devices page), the
// server answers READY on this device's authenticated install endpoint with the
// agent package (a presigned link + our SHA-256) and the SentinelOne site
// registration token. The Assistant downloads the package, verifies it, installs
// it silently with the privileged process, and reports the outcome. The token is
// held in memory only and never written to disk (except the one macOS exception
// forced by SentinelOne), logged, or shown in the UI.
//
// Design: Confluence "Security 17 · Device Installation". Server contract: WP-33.
//
// The install runs only in the elevated/SYSTEM process (gated on is_root), so the
// installer inherits admin rights and the non-elevated UI process never races it.

use hbb_common::{bail, log, ResultType};
use serde::Deserialize;
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use workedin_update::agent_signature;
use workedin_update::verify::Signature;

const DOWNLOAD_TIMEOUT_SECS: u64 = 120;
/// Spacing between install polls while NOT yet protected. This is only a safety
/// net: responsiveness comes from the heartbeat `security` signal, which triggers
/// an immediate poll within seconds of the owner clicking "Protect" (see
/// `request_immediate_poll`). So this can stay slow without the UI feeling stuck.
const BASE_POLL_SECS: u64 = 300; // 5 min (not protected) — signal-driven otherwise
/// After a failed attempt (download or installer), wait this long before trying
/// again — a time-based backoff rather than a permanent stop, so a transient fault
/// recovers on a long-lived process without retrying every minute. Matches the
/// server's ~15 min READY re-issue cadence.
const FAILURE_BACKOFF_SECS: u64 = 900; // 15 min
/// Spacing between polls once the computer is protected (agent installed, or the
/// server reports a terminal/protected state). We keep polling — never latch for
/// good — so that a later "stop protecting" (remote uninstall) and re-protect is
/// noticed, but at a relaxed cadence that barely touches the server. A state
/// change (NOT_CHOSEN, or READY with the agent gone) is picked up at the next
/// slow poll and then handled at the base cadence again.
const PROTECTED_POLL_SECS: u64 = 900; // 15 min
/// After a "reboot required first" install (code 2009: a previous removal is
/// pending a restart), the ONLY thing that resolves it is a restart — which
/// restarts this process and makes the first poll run immediately anyway. So
/// until then, re-checking is pointless and would re-download the whole package;
/// wait a long time (not the 15-min failure backoff) to avoid that waste.
const REBOOT_REQUIRED_RECHECK_SECS: u64 = 6 * 3600; // 6 h
/// Hard cap on the downloaded package size. The presigned URL carries no auth
/// header, and this runs in the elevated/SYSTEM process, so the body is read
/// bounded to avoid a memory-exhaustion response. SentinelOne installers are far
/// smaller than this.
const MAX_PACKAGE_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB

/// Server install state (final WP-33 contract). `Unknown` for any value we don't
/// recognize, so a newer server state never triggers an install.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallState {
    Ready,
    /// Installing, or the agent is enrolling at SentinelOne. Do NOT install again;
    /// keep polling (the server re-answers READY after ~15 min if it stalls).
    InProgress,
    /// Not chosen by the owner — or the owner stopped protecting this computer.
    /// Never install; the server handles any remote uninstall itself.
    NotChosen,
    /// The owner stopped protecting this computer and the provider is removing its
    /// agent right now. Never install; the UI shows a "being removed" state until
    /// the agent is gone (then the server answers NOT_CHOSEN).
    Removing,
    NotReady,
    NoPackage,
    NoInstaller,
    ExpertOnly,
    Protected,
    Unknown,
}

impl InstallState {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "READY" => Self::Ready,
            "IN_PROGRESS" => Self::InProgress,
            "NOT_CHOSEN" => Self::NotChosen,
            "REMOVING" => Self::Removing,
            "NOT_READY" => Self::NotReady,
            "NO_PACKAGE" => Self::NoPackage,
            "NO_INSTALLER" => Self::NoInstaller,
            "EXPERT_ONLY" => Self::ExpertOnly,
            "PROTECTED" => Self::Protected,
            _ => Self::Unknown,
        }
    }

    /// A terminal state (PROTECTED): nothing more to install this pass, so polling
    /// continues at the relaxed protected cadence rather than the base one.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Protected)
    }
}

/// The install endpoint response. Deliberately NOT `Debug`/`Serialize`: the
/// `site_token` must never reach a log line or the UI, so the type can't be
/// printed wholesale.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InstallResponse {
    state: String,
    #[serde(default)]
    package_url: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    site_token: Option<String>,
    // `fileName`/`version`/`fileSize` from the contract are intentionally not read:
    // the on-disk installer name is fixed (INSTALLER_NAME) for path safety, and the
    // bounded SHA-256'd download doesn't need the advertised size. serde ignores the
    // extra keys.
}

/// The OS token for the install endpoint, or None on an unsupported platform.
pub fn os_param() -> Option<&'static str> {
    if cfg!(target_os = "windows") {
        Some("WINDOWS")
    } else if cfg!(target_os = "macos") {
        Some("MACOS")
    } else {
        None
    }
}

/// The architecture token for the install endpoint, or None if unmapped.
pub fn arch_param() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("X64"),
        "aarch64" => Some("ARM64"),
        _ => None,
    }
}

/// Lowercase hex SHA-256. Pure.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Outcome of running the SentinelOne Windows installer, from its exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    /// Installed and active.
    Installed,
    /// Installed, but a reboot is needed to finish (SentinelOne codes 100/103/104).
    RebootNeeded,
    /// The installer could NOT install because a previous removal/operation is
    /// still pending a restart. The agent is NOT on disk yet; after the user
    /// restarts, the pending removal clears and the install proceeds on its own.
    /// (SentinelOne code 2009.)
    RebootRequiredFirst,
    /// Transient: another MSI install/uninstall is already running. Nothing is
    /// wrong — retry shortly. (Windows code 1618.)
    Busy,
    /// Failed, with a reason the client can read.
    Failed(String),
}

/// Map a SentinelOne Windows-installer exit code to an outcome. Pure.
/// 0 = success; SentinelOne's 100/103/104 and the standard Windows/MSI
/// reboot-required codes 3010/1641 = success-reboot-needed; 2009 = a previous
/// removal is pending a restart (install blocked until then); 1618 = another
/// install is already running (transient); 1633 = platform unsupported; else a
/// generic failure carrying the raw code for support.
pub fn windows_outcome(code: i32) -> InstallOutcome {
    match code {
        0 => InstallOutcome::Installed,
        100 | 103 | 104 | 3010 | 1641 => InstallOutcome::RebootNeeded,
        2009 => InstallOutcome::RebootRequiredFirst,
        1618 => InstallOutcome::Busy,
        1633 => InstallOutcome::Failed(
            "this device's operating system or architecture isn't supported by the security agent (installer code 1633)".to_string(),
        ),
        other => InstallOutcome::Failed(format!("the security installer reported an error (code {other})")),
    }
}

// --- Latest protection status for the UI (never contains the token) ---------

/// What the UI shows about protection. Mapped to EN/FR copy on the UI side.
#[derive(Debug, Clone, Default)]
pub struct ProtectionStatus {
    pub state: String,
    pub other_antivirus: Option<String>,
    pub reboot_needed: bool,
    pub macos_approvals_pending: bool,
    pub reason: Option<String>,
    /// 0..=100 while downloading; `None` otherwise.
    pub progress: Option<u8>,
    pub agent_version: Option<String>,
    /// Unix seconds at which the next automatic retry is due, so the UI can show a
    /// "retry in N min" countdown; `None` when not backing off. Absolute (not a
    /// remaining-seconds value) because the status timestamp is refreshed by the
    /// heartbeat and so can't be used as the countdown's base.
    pub retry_at: Option<u64>,
}

static STATUS: Mutex<Option<(ProtectionStatus, u64)>> = Mutex::new(None);

/// Unix seconds, or 0 if the clock is before the epoch.
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn set_status(s: ProtectionStatus) {
    *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = Some((s, now_secs()));
}

/// Refresh the status timestamp without changing the status. Called from the
/// heartbeat so a LIVE service keeps `updatedAt` current between the sparse
/// status changes (the state only changes on a poll, which can be 15 min apart
/// once protected). The UI uses the age of `updatedAt` to tell a running service
/// from a stopped one; without this touch a protected machine would look stale.
/// No-op in processes that never set a status (only the elevated `--server` does).
pub fn touch_status() {
    let mut g = STATUS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, at)) = g.as_mut() {
        *at = now_secs();
    }
}

/// The latest protection status as JSON for the UI (`{}` when unknown). Never
/// includes the site token. `updatedAt` is Unix seconds so the UI can treat a
/// stale status as unknown.
pub fn protection_status_json() -> String {
    let guard = STATUS.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some((s, at)) => json!({
            "state": s.state,
            "otherAntivirus": s.other_antivirus,
            "rebootNeeded": s.reboot_needed,
            "macosApprovalsPending": s.macos_approvals_pending,
            "reason": s.reason,
            "progress": s.progress,
            "agentVersion": s.agent_version,
            "retryAt": s.retry_at,
            "updatedAt": at,
        })
        .to_string(),
        None => "{}".to_string(),
    }
}

// --- Poll entry (called from the heartbeat) --------------------------------

/// Set while a poll/install is running on its worker thread, so overlapping
/// heartbeats don't start a second.
static IN_PROGRESS: AtomicBool = AtomicBool::new(false);
/// Whether the just-finished install needs a reboot to finish (for the report/UI
/// on the id-read retry path, where the exit code is no longer in hand). Process-
/// local by design: after a restart the reboot has happened, so the agent can
/// register and no reboot is outstanding.
static REBOOT_NEEDED: AtomicBool = AtomicBool::new(false);
/// Unix-ms before which the next poll is skipped (base cadence + failure backoff).
static NEXT_POLL_MS: AtomicU64 = AtomicU64::new(0);
/// Set by a heartbeat `security` signal to make the very next `poll_once` bypass
/// the time gate, so the Assistant reacts within seconds of the owner's click
/// instead of waiting for the poll cadence. Consumed (cleared) by that poll.
static FORCE_POLL: AtomicBool = AtomicBool::new(false);
/// Set once THIS process has begun (or accounted for) an install. Install state
/// lives only in memory, so a fresh process after a restart has this false. It
/// lets us tell "the backend says IN_PROGRESS because WE are installing" from
/// "the backend says IN_PROGRESS because a PREVIOUS process was installing and
/// got killed (restart) — its download/install is gone and must be restarted".
static INSTALL_ATTEMPTED: AtomicBool = AtomicBool::new(false);

/// Whether an agent install or removal is under way here (a poll on its worker
/// thread, or a state the server says is still moving), so the Assistant doesn't
/// update itself in the middle of it (WP-83).
pub fn busy() -> bool {
    IN_PROGRESS.load(Ordering::SeqCst)
        || STATUS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or(false, |(s, _)| {
                matches!(
                    s.state.as_str(),
                    "DOWNLOADING" | "INSTALLING" | "REGISTERING" | "IN_PROGRESS" | "REMOVING"
                )
            })
}

/// Ask the next `poll_once` to run immediately, ignoring the base/backoff time
/// gate. Called from the heartbeat when the server's reply carries the `security`
/// signal (chosen / being stopped / stalled install / unreported agent). It does
/// NOT itself poll; the heartbeat's own `poll_once` call (right after
/// `register_device`) picks the flag up. Harmless off the elevated process — that
/// process's `poll_once` early-returns anyway.
pub fn request_immediate_poll() {
    FORCE_POLL.store(true, Ordering::SeqCst);
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Push the next allowed poll out by `secs` from now.
fn defer_poll(secs: u64) {
    NEXT_POLL_MS.store(now_ms().saturating_add(secs.saturating_mul(1000)), Ordering::SeqCst);
}

/// Whether this build installs Protect by itself. Windows only (WP-283): elsewhere
/// the install poll never runs, whatever the platform answers, so a root macOS
/// daemon never downloads or runs an installer (WP-291; macOS is WP-295).
pub const SELF_INSTALL_SUPPORTED: bool = cfg!(windows);

/// One install-poll pass, safe to call on every heartbeat tick. It runs only in
/// the elevated process, never concurrently with itself, and polls at a relaxed
/// cadence once protected (it never stops, so a later un-protect is noticed).
/// The actual work runs on a WORKER THREAD — the download and installer can take
/// minutes and must not stall the heartbeat (register_device, the audit flush,
/// assessment polling). `IN_PROGRESS` keeps the worker single-flight.
pub fn poll_once() {
    if !SELF_INSTALL_SUPPORTED {
        return;
    }
    // Install requires admin; only the elevated/SYSTEM process does it, which also
    // avoids the UI and service processes both installing.
    if !crate::platform::is_root()
        || !(crate::workedin::is_logged_in() || crate::workedin::is_paired())
    {
        return;
    }
    let (Some(os), Some(arch)) = (os_param(), arch_param()) else {
        return; // unsupported platform/arch — nothing to do
    };
    // Time gate: poll at the base cadence (and longer after a failure), not every
    // heartbeat. Cheap to call from each tick; it mostly returns here. A heartbeat
    // `security` signal sets FORCE_POLL to bypass the gate once, so a click is acted
    // on within seconds; the flag is consumed here (at most one forced poll).
    let forced = FORCE_POLL.swap(false, Ordering::SeqCst);
    if !forced && now_ms() < NEXT_POLL_MS.load(Ordering::SeqCst) {
        return;
    }
    // Single-flight: skip if a poll/install is already running on its thread. (A
    // signal that arrives mid-install is a no-op: the running install covers it.)
    if IN_PROGRESS.swap(true, Ordering::SeqCst) {
        return;
    }
    // Default spacing until the next poll; a failure extends it (defer_poll).
    defer_poll(BASE_POLL_SECS);
    std::thread::spawn(move || {
        let result = std::panic::catch_unwind(|| run_poll(os, arch));
        IN_PROGRESS.store(false, Ordering::SeqCst);
        match result {
            // Errors here never include the token (responses are parsed, not logged).
            // A failed status fetch / malformed response gets the longer failure
            // backoff, not the base cadence.
            Ok(Err(e)) => {
                log::debug!("workedin security install poll: {e}");
                defer_poll(FAILURE_BACKOFF_SECS);
            }
            Err(_) => {
                log::debug!("workedin security install poll panicked");
                defer_poll(FAILURE_BACKOFF_SECS);
            }
            Ok(Ok(())) => {}
        }
    });
}

/// What a poll should do, decided purely from the server's state and whether the
/// agent is already on disk. Kept separate from `run_poll` so the lifecycle
/// (install → protected → released → re-chosen → reinstall) is unit-testable
/// without the network or filesystem.
///
/// `agent_present` (a durable filesystem check) is the single reinstall guard: it
/// stays correct across restarts AND flips back to false once the server remotely
/// uninstalls the agent (owner un-protected), so a later re-protect reinstalls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PollAction {
    /// Terminal/protected: record it and keep polling at the relaxed cadence.
    Protected,
    /// Server wants this computer protected and the agent is already here: just
    /// (re-)read its id and report INSTALLED — never reinstall.
    AlreadyInstalled,
    /// Server says READY and the agent is absent: install now.
    Install,
    /// Server says IN_PROGRESS, the agent is absent, and THIS process has no
    /// install in flight — i.e. a previous process was installing and got killed
    /// (the Assistant/service restarted), so its download/install is gone. Report
    /// it interrupted so the backend re-issues READY and the next poll reinstalls,
    /// instead of sitting Idle until the backend's ~15-min stall timeout.
    ReportInterrupted,
    /// The owner stopped protecting and the agent is being removed (REMOVING):
    /// never install; the UI shows "being removed", then "removed" once the agent
    /// is actually gone locally.
    Removing,
    /// Not chosen / not ready / no package yet: nothing to install this pass. If
    /// the owner stopped protecting (NOT_CHOSEN) we must NOT report INSTALLED; the
    /// server drives the remote uninstall.
    Idle,
}

/// `install_attempted` = whether THIS process has begun/accounted-for an install
/// (false right after a restart). It distinguishes an IN_PROGRESS we own from one
/// left behind by a killed process.
fn decide(state: InstallState, agent_present: bool, install_attempted: bool) -> PollAction {
    if state.is_terminal() {
        return PollAction::Protected;
    }
    match state {
        InstallState::Ready | InstallState::InProgress if agent_present => {
            PollAction::AlreadyInstalled
        }
        InstallState::Ready => PollAction::Install,
        // Owner stopped protecting; the provider is removing the agent. Never
        // install; just reflect it in the UI.
        InstallState::Removing => PollAction::Removing,
        // Backend thinks an install is in progress but the agent isn't here. If we
        // never started one in this process, a previous process's install was
        // interrupted (restart) → report it so the backend hands out READY again.
        // If we did start one, stay Idle (don't re-report; it's ours or just-failed).
        InstallState::InProgress if !install_attempted => PollAction::ReportInterrupted,
        _ => PollAction::Idle,
    }
}

fn run_poll(os: &str, arch: &str) -> ResultType<()> {
    let body = crate::workedin::api::security_install_status(os, arch)?;
    let resp: InstallResponse = serde_json::from_str(&body)?;
    let state = InstallState::parse(&resp.state);
    // Observability: record every poll's state (NO_INSTALLER / NOT_CHOSEN / READY /
    // IN_PROGRESS / …) — the non-install paths are otherwise silent (WP-82).
    log::debug!("workedin security poll: state={}", resp.state);

    let present = agent_present();
    match decide(state, present, INSTALL_ATTEMPTED.load(Ordering::SeqCst)) {
        PollAction::Protected => {
            // Keep polling (relaxed) so a later remote uninstall / re-protect is
            // still noticed. Never latch for good.
            set_status(ProtectionStatus {
                state: resp.state.clone(),
                agent_version: agent_version(),
                ..Default::default()
            });
            defer_poll(PROTECTED_POLL_SECS);
            Ok(())
        }
        PollAction::AlreadyInstalled => {
            finalize_installed(false);
            Ok(())
        }
        PollAction::Install => {
            // The package fields + token must be present on a READY response.
            let (Some(url), Some(sha256), Some(token)) =
                (resp.package_url.as_deref(), resp.sha256.as_deref(), resp.site_token.as_deref())
            else {
                bail!("install READY but package/token fields were missing");
            };
            install_ready(url, sha256, token)
        }
        PollAction::ReportInterrupted => {
            // A previous process's install was killed (restart) mid-flight; the
            // backend still thinks it's IN_PROGRESS. Report FAILED so it hands out
            // READY again and the next poll reinstalls — rather than waiting for the
            // backend's own stall timeout. Mark attempted so we report this once.
            // Shown verbatim to the owner on the web, so keep it accurate (don't
            // assert a restart as the only cause) and reassuring.
            let reason = "A previous installation didn't finish (for example, the \
                computer restarted). It starts again automatically.";
            INSTALL_ATTEMPTED.store(true, Ordering::SeqCst);
            set_status(ProtectionStatus {
                state: "FAILED".to_string(),
                reason: Some(reason.to_string()),
                ..Default::default()
            });
            // `interrupted:true` lets the backend distinguish this from a genuine
            // install failure (it ignores unknown fields otherwise); the state stays
            // FAILED so a backend that only knows FAILED still re-issues READY.
            report(&json!({ "state": "FAILED", "reason": reason, "interrupted": true }));
            // Poll again right away (not after the base cadence): the backend hands
            // a FAILED device READY on its very next poll, and it won't raise the
            // "security" signal on FAILED. The one-shot INSTALL_ATTEMPTED guard above
            // keeps this from looping — one report, one immediate re-poll, then install.
            defer_poll(0);
            Ok(())
        }
        PollAction::Removing => {
            // Owner stopped protecting; the provider is removing the agent. Show
            // "being removed" until the agent is actually gone on disk, then flip to
            // a local "REMOVED" so the UI confirms it right away — the backend only
            // answers NOT_CHOSEN (which hides the card) up to a poll later. The 30-min
            // post-stop `security` signal keeps re-polling us so this stays current.
            let shown = if present { "REMOVING" } else { "REMOVED" };
            set_status(ProtectionStatus { state: shown.to_string(), ..Default::default() });
            Ok(())
        }
        PollAction::Idle => {
            // The UI maps the state to its message (e.g. NOT_CHOSEN → "ask your owner").
            set_status(ProtectionStatus { state: resp.state.clone(), ..Default::default() });
            Ok(())
        }
    }
}

/// After the installer has run successfully: read the agent's id and report
/// INSTALLED. The server REFUSES INSTALLED without the id (it matches the agent
/// and drives any later remote uninstall by it). `first_attempt` waits for the
/// agent to register (right after install); later re-report polls pass false.
///
/// A reboot-needed or macOS-approval-pending install hasn't registered yet, so the
/// id is unreadable: we report FAILED with an ACCURATE reason (reboot / approve to
/// finish) — the server/UI surface it as scenario 18 ("not connected yet"), the
/// backoff retries, and `agent_present()` guarantees the retry re-reads the id
/// rather than reinstalling. Once the agent registers, a later poll reports
/// INSTALLED. (Flagged to WP-33: a reboot/approval-pending success currently shows
/// as FAILED(reason) because agentUuid isn't available until the agent runs.)
fn finalize_installed(first_attempt: bool) {
    let reboot = REBOOT_NEEDED.load(Ordering::SeqCst);
    // No point waiting 2 minutes for an agent that can't register yet: a reboot is
    // pending, or (macOS) the user must still approve the extension + full disk
    // access. In those cases a single quick read; the re-report poll picks the id
    // up once the agent is running.
    let wait = first_attempt && !reboot && !cfg!(target_os = "macos");
    // Report REGISTERING once, right after a fresh install (first_attempt) — not on
    // every re-report poll, which would spam the state. Also surface it locally so
    // the in-app card can show "Finishing setup…" during the short registration wait.
    if first_attempt {
        set_status(ProtectionStatus {
            state: "REGISTERING".to_string(),
            reboot_needed: reboot,
            ..Default::default()
        });
        report(&json!({ "state": "REGISTERING" }));
    }
    let uuid = read_agent_uuid(wait);
    match uuid {
        Some(uuid) => {
            set_status(ProtectionStatus {
                state: "INSTALLED".to_string(),
                reboot_needed: reboot,
                agent_version: agent_version(),
                ..Default::default()
            });
            report(&json!({ "state": "INSTALLED", "agentUuid": uuid }));
            // Installed and reported — keep polling at the relaxed protected cadence
            // (never latch) so a later remote uninstall / re-protect is noticed.
            defer_poll(PROTECTED_POLL_SECS);
        }
        None => {
            let reason = if reboot {
                "agent installed; a reboot is required before it can finish registering"
            } else if cfg!(target_os = "macos") {
                "agent installed; approve the system extension and full disk access to finish"
            } else {
                "agent installed but its id could not be read yet"
            };
            set_status(ProtectionStatus {
                state: "FAILED".to_string(),
                reboot_needed: reboot,
                macos_approvals_pending: cfg!(target_os = "macos"),
                reason: Some(reason.to_string()),
                retry_at: Some(now_secs() + FAILURE_BACKOFF_SECS),
                ..Default::default()
            });
            report(&json!({ "state": "FAILED", "reason": reason }));
            defer_poll(FAILURE_BACKOFF_SECS);
        }
    }
}

/// Report progress/outcome to the server, best effort. A reporting failure must
/// never block the install state machine, so callers do not propagate it — it is
/// logged and retried implicitly by the next poll.
fn report(body: &serde_json::Value) {
    if let Err(e) = crate::workedin::api::security_install_result(body) {
        log::debug!("workedin security result report failed: {e}");
    }
}

/// Run the full READY install: download + verify (our checksum, then SentinelOne's
/// signature), report INSTALLING, install, report the outcome. The token is confined
/// to this function and the installer.
fn install_ready(url: &str, sha256: &str, token: &str) -> ResultType<()> {
    // Mark that THIS process is handling the install, so a concurrent/later poll
    // seeing the backend's IN_PROGRESS knows it's ours — not a killed predecessor's.
    INSTALL_ATTEMPTED.store(true, Ordering::SeqCst);
    // Only the platform's own storage is downloaded from (WP-332). The URL itself is
    // never logged or shown (it is presigned).
    if !agent_signature::package_url_allowed(url, S1_PACKAGE_HOSTS, agent_signature::S1_PACKAGE_PATH) {
        log::warn!("workedin security: refused the install package, its address isn't the platform's storage");
        fail_before_install(UNEXPECTED_SOURCE_REASON, true);
        return Ok(());
    }
    // Download + verify FIRST, before telling the server we're installing. A
    // failure here means we never started: carry a GENERIC reason (the presigned
    // URL + signature must never reach a log, the UI, or the server), surface it
    // locally for the UI, and do NOT POST a terminal FAILED — the server keeps the
    // device READY (its own ~15 min timeout re-issues READY) and we retry after the
    // failure backoff.
    let bytes = match download_and_verify(url, sha256) {
        Ok(b) => b,
        Err(e) => {
            set_status(ProtectionStatus {
                state: "FAILED".to_string(),
                reason: Some(e.to_string()),
                retry_at: Some(now_secs() + FAILURE_BACKOFF_SECS),
                ..Default::default()
            });
            defer_poll(FAILURE_BACKOFF_SECS);
            return Ok(());
        }
    };

    // Checksummed. Before anything runs it with full rights, it must also be
    // SentinelOne's own installer (WP-332): staged where only SYSTEM/root can change
    // it, then its signature checked on that very file. A refusal is reported FAILED
    // with a reason the owner can read, so it shows on the web; the platform hands
    // out READY again and the next attempt, after the backoff, downloads it afresh.
    let staged = match stage_installer(&bytes, INSTALLER_NAME) {
        Ok(s) => s,
        Err(reason) => {
            fail_before_install(&reason, false);
            return Ok(());
        }
    };
    drop(bytes);
    let signature = check_publisher(&staged.path);
    if let Some(reason) = refusal(&signature) {
        staged.remove();
        // Only an installer that isn't SentinelOne's is flagged; one that couldn't be
        // checked (a revocation server out of reach, say) is a plain failure.
        fail_before_install(reason, matches!(signature, Signature::NotOurs(_)));
        return Ok(());
    }

    // Downloaded + verified → we are actually installing now.
    let other_av = detect_other_antivirus();
    set_status(ProtectionStatus {
        state: "INSTALLING".to_string(),
        other_antivirus: other_av.clone(),
        ..Default::default()
    });
    report(&json!({ "state": "INSTALLING", "otherAntivirus": other_av }));

    log::info!("workedin security: package verified and signed by SentinelOne, installing");
    let outcome = run_installer(&staged, token);
    match outcome {
        InstallOutcome::Installed | InstallOutcome::RebootNeeded => {
            // The installer ran: the agent is now present on disk, so a later poll's
            // `agent_present()` guard prevents reinstalling. Read its id and report.
            REBOOT_NEEDED.store(matches!(outcome, InstallOutcome::RebootNeeded), Ordering::SeqCst);
            finalize_installed(true);
        }
        InstallOutcome::RebootRequiredFirst => {
            // A previous removal is pending a restart, so the installer refused and
            // the agent is NOT on disk. Surface a restart-required status (the UI
            // card shows its restart state) and report it; do NOT claim INSTALLED.
            // The retry is the restart itself: on the next service start NEXT_POLL_MS
            // is 0 so the first poll runs immediately, the pending removal is gone,
            // and the install proceeds — no 15-min backoff wait needed. We still set
            // the backoff as a safety net in case the process keeps running.
            // The backend surfaces this `reason` verbatim on the web page, so it is
            // a finished, client-facing sentence (raw code kept for support).
            let reason = "Restart this computer to finish removing the previous protection; \
                it then installs automatically. (code 2009)";
            set_status(ProtectionStatus {
                state: "FAILED".to_string(),
                reboot_needed: true,
                reason: Some(reason.to_string()),
                ..Default::default()
            });
            report(&json!({ "state": "FAILED", "reason": reason, "rebootRequired": true }));
            // The restart is the real retry (it restarts this process → immediate
            // poll). Wait long until then so we don't re-download the package every
            // 15 min while the user hasn't rebooted yet.
            defer_poll(REBOOT_REQUIRED_RECHECK_SECS);
        }
        InstallOutcome::Busy => {
            // Another install/uninstall is mid-flight (ours or the OS). Nothing is
            // wrong — retry soon rather than after the long failure backoff.
            let reason = "another installation is in progress; protection will finish \
                installing shortly (installer code 1618)";
            set_status(ProtectionStatus {
                state: "FAILED".to_string(),
                reason: Some(reason.to_string()),
                ..Default::default()
            });
            report(&json!({ "state": "FAILED", "reason": reason }));
            defer_poll(BASE_POLL_SECS);
        }
        InstallOutcome::Failed(reason) => {
            set_status(ProtectionStatus {
                state: "FAILED".to_string(),
                reason: Some(reason.clone()),
                retry_at: Some(now_secs() + FAILURE_BACKOFF_SECS),
                ..Default::default()
            });
            report(&json!({ "state": "FAILED", "reason": reason }));
            // Back off before retrying so a persistently failing installer (or the
            // mock's placeholder) doesn't re-run every poll — but a transient fault
            // still recovers after the backoff, without a restart.
            defer_poll(FAILURE_BACKOFF_SECS);
        }
    }
    Ok(())
}

/// The installer wasn't run: show why, report it, and try again after the backoff.
/// `untrusted` tells the platform the installer was refused for its signature.
fn fail_before_install(reason: &str, untrusted: bool) {
    set_status(ProtectionStatus {
        state: "FAILED".to_string(),
        reason: Some(reason.to_string()),
        retry_at: Some(now_secs() + FAILURE_BACKOFF_SECS),
        ..Default::default()
    });
    let mut body = json!({ "state": "FAILED", "reason": reason });
    if untrusted {
        body["untrustedPackage"] = json!(true);
    }
    report(&body);
    defer_poll(FAILURE_BACKOFF_SECS);
}

fn http() -> ResultType<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(DOWNLOAD_TIMEOUT_SECS))
        // Don't transparently decompress: our SHA-256 must run over the stored
        // bytes, not a decoded copy. `no_gzip` is guaranteed by this crate's reqwest
        // features; the `Accept-Encoding: identity` request header (below) covers the
        // rest without depending on cross-crate feature unification. The server must
        // also store the package without a Content-Encoding (flagged to WP-33).
        .no_gzip()
        .build()?)
}

/// Minimum seconds between DOWNLOADING progress reports.
const PROGRESS_MIN_SECS: u64 = 3;

/// Post a DOWNLOADING progress report (best-effort via `report`) and update the
/// local UI status so the in-app card can show a live progress bar.
fn report_download(progress: u8) {
    set_status(ProtectionStatus {
        state: "DOWNLOADING".to_string(),
        progress: Some(progress),
        ..Default::default()
    });
    report(&json!({ "state": "DOWNLOADING", "progress": progress }));
}

/// Whether a mid-download progress report is due: the rarer of "every 10%" and
/// "at most once per 3s" — i.e. BOTH a new 10-point bucket AND the min interval
/// have passed. Pure → unit-testable. (0% and 100% are always sent separately.)
/// The backup agent's download reports on the same cadence (WP-517).
pub(super) fn progress_due(pct: u8, last_pct: u8, since: Duration) -> bool {
    pct >= last_pct.saturating_add(10) && since >= Duration::from_secs(PROGRESS_MIN_SECS)
}

/// Download the package from the presigned URL (no auth header) and verify our
/// SHA-256, reporting DOWNLOADING progress as it streams. Errors are generic
/// (never the URL/signature or raw transport text). The body is read bounded
/// (`MAX_PACKAGE_BYTES`); progress uses Content-Length when present.
fn download_and_verify(url: &str, sha256_expected: &str) -> ResultType<Vec<u8>> {
    use std::io::Read;
    let resp = match http()?.get(url).header("Accept-Encoding", "identity").send() {
        Ok(r) => r,
        Err(_) => bail!("could not download the install package"),
    };
    let resp = match resp.error_for_status() {
        Ok(r) => r,
        Err(_) => bail!("the install package download was refused"),
    };
    // Trust Content-Length only within our cap, for the progress %; the read itself
    // is still bounded by MAX_PACKAGE_BYTES regardless.
    let total = resp.content_length().filter(|&t| t > 0 && t <= MAX_PACKAGE_BYTES);

    report_download(0); // always 0 at the start

    // Pre-size from Content-Length but cap the up-front allocation (a forged large
    // Content-Length must not let a no-auth response trigger a huge alloc; the Vec
    // still grows as real bytes arrive, bounded by MAX_PACKAGE_BYTES).
    let prealloc = total.map(|t| t.min(16 * 1024 * 1024) as usize).unwrap_or(0);
    let mut buf: Vec<u8> = Vec::with_capacity(prealloc);
    let mut reader = resp.take(MAX_PACKAGE_BYTES + 1);
    let mut chunk = [0u8; 65536];
    let mut last_pct: u8 = 0;
    let mut last_report = Instant::now();
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => bail!("the install package download was interrupted"),
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() as u64 > MAX_PACKAGE_BYTES {
            bail!("the install package is unexpectedly large");
        }
        if let Some(total) = total {
            // Cap mid-stream at 99; 100 is sent once the stream ends.
            let pct = ((buf.len() as u64 * 100 / total).min(99)) as u8;
            if progress_due(pct, last_pct, last_report.elapsed()) {
                report_download(pct);
                last_pct = pct;
                last_report = Instant::now();
            }
        }
    }

    report_download(100); // always 100 at the end

    if !sha256_hex(&buf).eq_ignore_ascii_case(sha256_expected.trim()) {
        bail!("the install package failed its integrity check");
    }
    Ok(buf)
}

/// Fixed on-disk installer name. We control it (the server-provided `fileName` is
/// never used for a path), so a crafted `fileName` can't influence where we write
/// or run — no traversal, no drive prefix, no alternate data stream.
#[cfg(windows)]
const INSTALLER_NAME: &str = "SentinelOneInstaller.exe";
#[cfg(target_os = "macos")]
const INSTALLER_NAME: &str = "SentinelOne.pkg";
#[cfg(not(any(windows, target_os = "macos")))]
const INSTALLER_NAME: &str = "SentinelOneInstaller";

// ----- Whose installer it is (WP-332) ----------------------------------------------
//
// The platform's reply gives the package URL and its SHA-256 together, so the
// checksum only proves the download is what the platform meant. Before anything runs
// it with full rights, the installer must also carry SentinelOne's own signature
// (`workedin_update::agent_signature`). The pins are baked in; a build can replace
// them (comma-separated, so a rollover can list the old and the new value).

#[cfg(windows)]
const S1_SIGNER: &str = match option_env!("WORKEDIN_S1_SIGNER") {
    Some(s) => s,
    None => agent_signature::S1_SIGNER,
};
#[cfg(windows)]
const S1_SIGNER_EKUS: &str = match option_env!("WORKEDIN_S1_SIGNER_EKUS") {
    Some(s) => s,
    None => agent_signature::S1_SIGNER_EKUS,
};
#[cfg(windows)]
const S1_SIGNER_THUMBPRINTS: &str = match option_env!("WORKEDIN_S1_SIGNER_THUMBPRINTS") {
    Some(s) => s,
    None => "",
};
#[cfg(windows)]
const S1_ISSUER_KEY_IDS: &str = match option_env!("WORKEDIN_S1_ISSUER_KEY_IDS") {
    Some(s) => s,
    None => agent_signature::S1_ISSUER_KEY_IDS,
};
#[cfg(windows)]
const S1_ROOT_THUMBPRINTS: &str = match option_env!("WORKEDIN_S1_ROOT_THUMBPRINTS") {
    Some(s) => s,
    None => agent_signature::S1_ROOT_THUMBPRINTS,
};
const S1_PACKAGE_HOSTS: &str = match option_env!("WORKEDIN_S1_PACKAGE_HOSTS") {
    Some(s) => s,
    None => agent_signature::S1_PACKAGE_HOSTS,
};
#[cfg(target_os = "macos")]
const S1_TEAM_IDS: &str = match option_env!("WORKEDIN_S1_TEAM_IDS") {
    Some(s) => s,
    None => agent_signature::S1_TEAM_IDS,
};

/// Shown verbatim to the owner on the web (and in the app) when the installer isn't
/// SentinelOne's. Nothing ran, and the next attempt downloads it again.
const UNTRUSTED_PACKAGE_REASON: &str = "The security agent installer we received isn't \
    signed by SentinelOne, so it wasn't run. It is tried again automatically.";
/// When the platform's reply points somewhere other than its own storage.
const UNEXPECTED_SOURCE_REASON: &str = "The security agent installer's address isn't \
    Workedin's storage, so it wasn't downloaded. It is tried again automatically.";
/// The same, when the signature couldn't be checked on this computer.
const UNVERIFIED_PACKAGE_REASON: &str = "The security agent installer's signature \
    couldn't be checked on this computer, so it wasn't run. It is tried again automatically.";

/// The installer, written to a folder only SYSTEM/administrators (root on macOS) can
/// change, so what was checked is what runs.
pub(crate) struct Staged {
    dir: std::path::PathBuf,
    pub(crate) path: std::path::PathBuf,
}

impl Staged {
    /// The staging folder: SYSTEM and administrators only on Windows, root only on macOS.
    pub(crate) fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    pub(crate) fn remove(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The name every staging folder starts with (backup_logs.rs cleans up after them).
pub(crate) const STAGING_PREFIX: &str = "wi-sec-";

fn staging_dir() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("{STAGING_PREFIX}{}", uuid::Uuid::new_v4()))
}

/// Write the package to a fresh folder that only SYSTEM and administrators can change.
/// The system temp folder can let any user add files to the folders under it, and the
/// installer would load a DLL planted next to it.
#[cfg(windows)]
pub(crate) fn stage_installer(bytes: &[u8], name: &str) -> Result<Staged, String> {
    use std::io::Write;
    let dir = staging_dir();
    let staged = (|| -> std::io::Result<std::path::PathBuf> {
        std::fs::create_dir_all(&dir)?;
        let d = dir.to_string_lossy().to_string();
        let out = std::process::Command::new("icacls")
            .args([d.as_str(), "/inheritance:r"])
            .args(["/grant:r", "*S-1-5-18:(OI)(CI)F"]) // SYSTEM
            .args(["/grant:r", "*S-1-5-32-544:(OI)(CI)F"]) // Administrators
            .args(["/Q"])
            .output()?;
        if !out.status.success() {
            return Err(std::io::Error::new(std::io::ErrorKind::Other, "icacls failed"));
        }
        // Anything added before the ACL was set keeps its own owner: refuse the folder.
        if std::fs::read_dir(&dir)?.next().is_some() {
            return Err(std::io::Error::new(std::io::ErrorKind::Other, "staging folder not empty"));
        }
        let path = dir.join(name);
        std::fs::File::create(&path)?.write_all(bytes)?;
        Ok(path)
    })();
    match staged {
        Ok(path) => Ok(Staged { dir, path }),
        Err(_) => {
            let _ = std::fs::remove_dir_all(&dir);
            Err("could not stage the installer".to_string())
        }
    }
}

/// Write the package to a fresh root-only (0700) folder.
#[cfg(target_os = "macos")]
pub(crate) fn stage_installer(bytes: &[u8], name: &str) -> Result<Staged, String> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let dir = staging_dir();
    let path = dir.join(name);
    let staged = (|| -> std::io::Result<()> {
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        std::fs::File::create(&path)?.write_all(bytes)?;
        Ok(())
    })();
    match staged {
        Ok(()) => Ok(Staged { dir, path }),
        Err(_) => {
            let _ = std::fs::remove_dir_all(&dir);
            Err("could not stage the installer".to_string())
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) fn stage_installer(_bytes: &[u8], _name: &str) -> Result<Staged, String> {
    Err("silent install is only supported on Windows and macOS".to_string())
}

/// Whether the staged installer carries SentinelOne's signature: Windows finds it
/// validly signed, with no revoked certificate in its chain (checked online), by
/// SentinelOne's pinned certificate, issued by the pinned CA under the pinned root.
#[cfg(windows)]
fn check_publisher(path: &std::path::Path) -> Signature {
    let pin = agent_signature::windows_pin(S1_SIGNER, S1_SIGNER_THUMBPRINTS, S1_SIGNER_EKUS);
    let issuer = agent_signature::IssuerPin::new(S1_ISSUER_KEY_IDS, S1_ROOT_THUMBPRINTS);
    let refused: Vec<&String> = pin.refused.iter().chain(&issuer.refused).collect();
    if !refused.is_empty() {
        log::warn!("workedin security: these installer signer pins can't be a pin, so are ignored: {refused:?}");
    }
    let (hresult, chain) = super::wintrust::verify(path);
    if let Some(verdict) = agent_signature::trust_result(hresult) {
        return verdict;
    }
    agent_signature::windows_chain_signature(&chain, &pin, &issuer)
}

/// Whether the staged package is signed with SentinelOne's Developer ID Installer
/// certificate (`pkgutil` also checks the chain up to Apple's root).
#[cfg(target_os = "macos")]
fn check_publisher(path: &std::path::Path) -> Signature {
    let out = std::process::Command::new("/usr/sbin/pkgutil")
        .arg("--check-signature")
        .arg(path)
        .output();
    match out {
        Ok(o) => agent_signature::macos_signature(
            o.status.success(),
            &String::from_utf8_lossy(&o.stdout),
            &agent_signature::team_ids(S1_TEAM_IDS),
        ),
        Err(e) => Signature::Unknown(format!("couldn't run pkgutil: {e}")),
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn check_publisher(_path: &std::path::Path) -> Signature {
    Signature::Unknown("no installer signature check on this platform".to_string())
}

/// `--workedin-check-agent-installer <file>`: run the same check the service runs
/// before installing (WP-332) on a file, and say what it found. Read-only, any user;
/// for support and for testing a real, a re-signed or a tampered installer without
/// installing anything. Exit code 0 = SentinelOne's, 1 = not, 2 = couldn't check.
pub fn check_installer_file(path: &str) -> i32 {
    let (code, what) = match check_publisher(std::path::Path::new(path)) {
        Signature::Ours => (0, "signed by SentinelOne: it would be run".to_string()),
        Signature::NotOurs(why) => (1, format!("refused, not SentinelOne's: {why}")),
        Signature::Unknown(why) => (2, format!("refused, couldn't be checked: {why}")),
    };
    println!("{what}");
    code
}

/// The reason reported when the installer wasn't run, or None when it's SentinelOne's.
/// What the check found goes to the log only (it may name another publisher).
fn refusal(signature: &Signature) -> Option<&'static str> {
    match signature {
        Signature::Ours => None,
        Signature::NotOurs(why) => {
            log::warn!("workedin security: refused the installer, it isn't SentinelOne's: {why}");
            Some(UNTRUSTED_PACKAGE_REASON)
        }
        Signature::Unknown(why) => {
            log::warn!("workedin security: refused the installer, its signature couldn't be checked: {why}");
            Some(UNVERIFIED_PACKAGE_REASON)
        }
    }
}

/// Run the staged, checked SentinelOne installer. The token is an argument (process
/// memory), never logged — do NOT log args here.
#[cfg(windows)]
fn run_installer(staged: &Staged, token: &str) -> InstallOutcome {
    // SentinelOne generic installer, quiet, token at install time:
    //   SentinelOneInstaller_windows_….exe -t <siteToken> -q
    // We are SYSTEM (is_root gate), so the child inherits admin.
    let status = std::process::Command::new(&staged.path)
        .arg("-t")
        .arg(token)
        .arg("-q")
        .status();

    // Do NOT delete the staged dir here: the Windows installer commonly spawns a
    // background bootstrapper and returns while it keeps running, so removing its
    // files now could break it. The exe holds no secret (the token is only an
    // argument), and the OS reclaims the temp directory.
    match status {
        Ok(s) => windows_outcome(s.code().unwrap_or(-1)),
        Err(_) => InstallOutcome::Failed("could not start the installer".to_string()),
    }
}

#[cfg(target_os = "macos")]
fn run_installer(staged: &Staged, token: &str) -> InstallOutcome {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    // SentinelOne's macOS installer reads the token from a file next to the .pkg.
    // This is the one forced exception to "never on disk": written only now, after
    // the package was checked, in the root-only dir, and deleted with it right after
    // the installer exits.
    let written = (|| -> std::io::Result<()> {
        let token_file = staged.dir.join("com.sentinelone.registration-token");
        let mut f = std::fs::File::create(&token_file)?;
        std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600))?;
        f.write_all(token.as_bytes())?;
        Ok(())
    })();
    if written.is_err() {
        staged.remove();
        return InstallOutcome::Failed("could not stage the installer".to_string());
    }

    // We are root (is_root gate), so no sudo needed. installer(8) is synchronous.
    let status = std::process::Command::new("/usr/sbin/installer")
        .arg("-pkg")
        .arg(&staged.path)
        .arg("-target")
        .arg("/")
        .status();

    // Delete the token file (and the whole dir) immediately, success or failure.
    staged.remove();

    match status {
        Ok(s) if s.success() => InstallOutcome::Installed,
        Ok(s) => InstallOutcome::Failed(format!("installer exited with code {}", s.code().unwrap_or(-1))),
        Err(_) => InstallOutcome::Failed("could not start the installer".to_string()),
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn run_installer(staged: &Staged, _token: &str) -> InstallOutcome {
    staged.remove();
    InstallOutcome::Failed("silent install is only supported on Windows and macOS".to_string())
}

/// How long to wait for the freshly-installed agent to register before giving up
/// on reading its id (it appears a few seconds after the installer exits).
const AGENT_ID_WAIT_SECS: u64 = 120;
const AGENT_ID_POLL_SECS: u64 = 5;

/// Read the installed SentinelOne agent's id for the INSTALLED report. With
/// `wait`, retries up to [`AGENT_ID_WAIT_SECS`] because the agent registers a few
/// seconds after the installer exits; without it (a later re-report poll, or a
/// reboot/approval-pending install that can't register yet), a single quick
/// attempt. `None` if unreadable. The CLI invocations below are from SentinelOne
/// docs/memory and are NOT yet verified on NFR — confirm there.
fn read_agent_uuid(wait: bool) -> Option<String> {
    if !wait {
        return read_agent_uuid_once();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(AGENT_ID_WAIT_SECS);
    loop {
        if let Some(id) = read_agent_uuid_once() {
            return Some(id);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_secs(AGENT_ID_POLL_SECS));
    }
}

/// Whether a SentinelOne agent is already installed on this machine — a durable
/// check (filesystem), so it stays correct across a restart and flips back to
/// false if the agent is remotely uninstalled — the single reinstall guard.
#[cfg(windows)]
fn agent_present() -> bool {
    agent_ctl_path().is_some()
}

#[cfg(target_os = "macos")]
fn agent_present() -> bool {
    std::path::Path::new("/usr/local/bin/sentinelctl").exists()
}

#[cfg(not(any(windows, target_os = "macos")))]
fn agent_present() -> bool {
    false
}

/// Locate `SentinelCtl.exe` under `C:\Program Files\SentinelOne\Sentinel Agent <ver>\`.
#[cfg(windows)]
fn agent_ctl_path() -> Option<std::path::PathBuf> {
    let base = std::path::Path::new(r"C:\Program Files\SentinelOne");
    std::fs::read_dir(base).ok()?.flatten().find_map(|e| {
        let p = e.path();
        let is_agent_dir = p.is_dir()
            && p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("Sentinel Agent"));
        let exe = p.join("SentinelCtl.exe");
        (is_agent_dir && exe.exists()).then_some(exe)
    })
}

/// The installed agent's version, parsed from its install directory name
/// (`Sentinel Agent 26.2.3.158` → `26.2.3.158`), so the UI can show it. Best
/// effort; `None` if the agent dir isn't found. Windows only — the macOS layout
/// doesn't expose the version this cheaply, and the card simply omits it there.
#[cfg(windows)]
fn agent_version() -> Option<String> {
    let base = std::path::Path::new(r"C:\Program Files\SentinelOne");
    std::fs::read_dir(base).ok()?.flatten().find_map(|e| {
        let p = e.path();
        if !p.is_dir() {
            return None;
        }
        let name = p.file_name().and_then(|n| n.to_str())?;
        let ver = name.strip_prefix("Sentinel Agent ")?.trim();
        (!ver.is_empty() && p.join("SentinelCtl.exe").exists()).then(|| ver.to_string())
    })
}

#[cfg(not(windows))]
fn agent_version() -> Option<String> {
    None
}

/// One attempt to read the agent id from SentinelOne's local CLI.
#[cfg(windows)]
fn read_agent_uuid_once() -> Option<String> {
    let ctl = agent_ctl_path()?;
    let out = crate::assessment::platform::win::run(ctl.to_str()?, &["agent_id"])?;
    parse_agent_id(&out)
}

#[cfg(target_os = "macos")]
fn read_agent_uuid_once() -> Option<String> {
    let out = std::process::Command::new("/usr/local/bin/sentinelctl")
        .arg("summary")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_agent_id(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn read_agent_uuid_once() -> Option<String> {
    None
}

/// Extract the agent id from `SentinelCtl agent_id` / `sentinelctl summary` output.
/// Pure → unit-testable. Accepts a bare id line, or a value on a line whose LABEL
/// is exactly an agent-id label. The id must be a canonical 36-char UUID or a
/// >=16-char bare hex/decimal token — strict enough that a date ("2024-10-10") or
/// an unrelated field can't be mistaken for it.
pub fn parse_agent_id(out: &str) -> Option<String> {
    fn is_canonical_uuid(s: &str) -> bool {
        s.len() == 36
            && s.chars().enumerate().all(|(i, c)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    c == '-'
                } else {
                    c.is_ascii_hexdigit()
                }
            })
    }
    fn is_long_token(s: &str) -> bool {
        // A bare SentinelOne agent id (decimal or hex), no separators, so a dashed
        // date can never qualify.
        s.len() >= 16 && s.chars().all(|c| c.is_ascii_hexdigit())
    }
    let looks_like_id = |s: &str| is_canonical_uuid(s) || is_long_token(s);

    // A bare single-line id (`SentinelCtl agent_id` prints just the id).
    let trimmed = out.trim();
    if looks_like_id(trimmed) {
        return Some(trimmed.to_string());
    }
    // Otherwise a value on a line whose LABEL is exactly an id label (not merely a
    // label that contains the substring "id", e.g. "Build ID" / "Last ID update").
    for line in out.lines() {
        let Some((label, value)) = line.split_once([':', '=']) else {
            continue;
        };
        let label = label.trim().to_ascii_lowercase();
        if matches!(label.as_str(), "agent id" | "agent uuid" | "uuid" | "id") {
            let value = value.trim();
            if looks_like_id(value) {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// The display name of an active non-Microsoft antivirus already on the machine,
/// so the app can warn that SentinelOne will replace it (scenario 9). Best effort.
#[cfg(windows)]
fn detect_other_antivirus() -> Option<String> {
    use crate::assessment::facts::is_microsoft_security_product;
    let out = crate::assessment::platform::win::run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue | \
             ForEach-Object { '{0}|{1}' -f $_.displayName, $_.instanceGuid }",
        ],
    )?;
    for line in out.lines() {
        let (name, guid) = line.split_once('|').unwrap_or((line, ""));
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let guid = guid.trim();
        let guid = (!guid.is_empty()).then_some(guid);
        if !is_microsoft_security_product(name, guid) {
            return Some(name.to_string());
        }
    }
    None
}

#[cfg(not(windows))]
fn detect_other_antivirus() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protect_installs_itself_on_windows_only() {
        // WP-283: whatever the platform answers, a Mac or Linux build never polls,
        // downloads or runs an installer, even from a root daemon.
        assert_eq!(SELF_INSTALL_SUPPORTED, cfg!(windows));
        #[cfg(not(windows))]
        {
            poll_once();
            assert!(!IN_PROGRESS.load(Ordering::SeqCst));
        }
    }

    #[test]
    fn only_sentinelones_installer_is_run() {
        assert_eq!(refusal(&Signature::Ours), None);
        assert_eq!(refusal(&Signature::NotOurs("signed by someone else".into())), Some(UNTRUSTED_PACKAGE_REASON));
        assert_eq!(refusal(&Signature::Unknown("pkgutil failed".into())), Some(UNVERIFIED_PACKAGE_REASON));
    }

    /// A real unsigned package, checked by the real `pkgutil`, is refused.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_unsigned_package_is_refused_on_macos() {
        let dir = staging_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let pkg = dir.join(INSTALLER_NAME);
        let built = std::process::Command::new("/usr/bin/pkgbuild")
            .args(["--nopayload", "--identifier", "ca.workedin.test.unsigned"])
            .arg(&pkg)
            .output();
        if !built.map_or(false, |o| o.status.success()) {
            let _ = std::fs::remove_dir_all(&dir);
            eprintln!("pkgbuild unavailable, skipped");
            return;
        }
        let signature = check_publisher(&pkg);
        let code = check_installer_file(&pkg.to_string_lossy());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(matches!(signature, Signature::NotOurs(_)), "{signature:?}");
        assert_eq!(code, 1, "--workedin-check-agent-installer says it's refused");
    }

    /// SentinelOne's real package passes the real `pkgutil` check. Run by hand with
    /// `WORKEDIN_S1_PKG=/path/to/Sentinel-Release-….pkg cargo test -- --ignored`.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore]
    fn sentinelones_real_package_passes_on_macos() {
        let path = std::env::var("WORKEDIN_S1_PKG").expect("WORKEDIN_S1_PKG");
        assert_eq!(check_publisher(std::path::Path::new(&path)), Signature::Ours);
        assert_eq!(check_installer_file(&path), 0);
    }

    #[test]
    fn install_state_parses_case_insensitively() {
        assert_eq!(InstallState::parse("READY"), InstallState::Ready);
        assert_eq!(InstallState::parse(" ready "), InstallState::Ready);
        assert_eq!(InstallState::parse("IN_PROGRESS"), InstallState::InProgress);
        assert_eq!(InstallState::parse("NOT_CHOSEN"), InstallState::NotChosen);
        assert_eq!(InstallState::parse("PROTECTED"), InstallState::Protected);
        assert_eq!(InstallState::parse("EXPERT_ONLY"), InstallState::ExpertOnly);
        assert_eq!(InstallState::parse("NO_INSTALLER"), InstallState::NoInstaller);
        // Anything unrecognized → Unknown, never a mistaken Ready.
        assert_eq!(InstallState::parse("SEATS_FULL"), InstallState::Unknown);
        assert_eq!(InstallState::parse(""), InstallState::Unknown);
        // PROTECTED is terminal (relaxed polling, no install); IN_PROGRESS keeps
        // polling at the base cadence without installing.
        assert!(InstallState::Protected.is_terminal());
        assert!(!InstallState::Ready.is_terminal());
        assert!(!InstallState::InProgress.is_terminal());
        assert!(!InstallState::NotChosen.is_terminal());
    }

    #[test]
    fn poll_never_latches_and_reinstalls_after_release() {
        // The full protect → release → re-protect lifecycle, decided purely from
        // (server state, agent-on-disk). This is the regression guard for the
        // DONE-latch bug: a client who stops protecting a computer and protects it
        // again must get a reinstall without the service restarting.

        use InstallState::*;
        // `attempted` = this process has begun an install (false after a restart).
        // 1. Fresh install: server says READY, agent absent → install.
        assert_eq!(decide(Ready, false, false), PollAction::Install);

        // 2. Installed: READY/IN_PROGRESS with the agent now present → just
        //    re-read the id and report, NEVER reinstall (no install loop).
        assert_eq!(decide(Ready, true, true), PollAction::AlreadyInstalled);
        assert_eq!(decide(InProgress, true, true), PollAction::AlreadyInstalled);

        // 3. Protected: terminal → keep polling (relaxed), nothing to do.
        assert_eq!(decide(Protected, true, true), PollAction::Protected);

        // 4. Released (owner stopped protecting): first REMOVING (agent being
        //    uninstalled) → never install, just reflect it; then NOT_CHOSEN → idle.
        //    Neither ever reports INSTALLED; the server drives the remote uninstall.
        assert_eq!(decide(Removing, true, true), PollAction::Removing);
        assert_eq!(decide(Removing, false, true), PollAction::Removing);
        assert_eq!(decide(NotChosen, true, true), PollAction::Idle);
        assert_eq!(decide(NotChosen, false, false), PollAction::Idle);

        // 5. Re-chosen after the remote uninstall removed the agent: READY with the
        //    agent GONE → installs again (the whole point — no latch, no restart).
        assert_eq!(decide(Ready, false, false), PollAction::Install);

        // Non-actionable states are always idle regardless of the agent/attempt.
        assert_eq!(decide(NoInstaller, false, false), PollAction::Idle);
        assert_eq!(decide(ExpertOnly, true, true), PollAction::Idle);
    }

    #[test]
    fn interrupted_install_is_reported_so_the_backend_reissues_ready() {
        use InstallState::*;
        // The restart-mid-install case: the backend still says IN_PROGRESS and the
        // agent isn't on disk. A FRESH process (attempted=false) means a previous
        // process's install was killed → report it interrupted so READY is re-issued.
        assert_eq!(decide(InProgress, false, false), PollAction::ReportInterrupted);
        // But once THIS process has started/accounted for an install, an IN_PROGRESS
        // with the agent still absent is ours (or just-failed) → stay Idle, no
        // re-report, no loop.
        assert_eq!(decide(InProgress, false, true), PollAction::Idle);
        // IN_PROGRESS with the agent present is always just a re-report, never an
        // interruption — regardless of attempted.
        assert_eq!(decide(InProgress, true, false), PollAction::AlreadyInstalled);
    }

    #[test]
    fn sha256_matches_known_vector() {
        // SHA-256 of the empty input.
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn windows_exit_codes_map_to_outcomes() {
        assert_eq!(windows_outcome(0), InstallOutcome::Installed);
        // SentinelOne's reboot codes + the standard Windows/MSI reboot codes.
        for reboot in [100, 103, 104, 3010, 1641] {
            assert_eq!(windows_outcome(reboot), InstallOutcome::RebootNeeded);
        }
        // 2009 = a previous removal is pending a restart (install blocked, agent
        // not on disk) — distinct from "installed, reboot to finish".
        assert_eq!(windows_outcome(2009), InstallOutcome::RebootRequiredFirst);
        // 1618 = another MSI install already running → transient, retry soon.
        assert_eq!(windows_outcome(1618), InstallOutcome::Busy);
        // 1633 = platform unsupported → a clear, non-generic failure reason.
        assert!(matches!(windows_outcome(1633), InstallOutcome::Failed(r) if r.contains("1633")));
        // Anything else → generic failure carrying the raw code for support.
        assert!(matches!(windows_outcome(1), InstallOutcome::Failed(r) if r.contains('1')));
        assert!(matches!(windows_outcome(-1), InstallOutcome::Failed(_)));
    }

    #[test]
    fn progress_reports_are_throttled_to_the_rarer_cadence() {
        let s = |n| Duration::from_secs(n);
        // Needs BOTH a new 10-point bucket AND >= 3s since the last report.
        assert!(progress_due(10, 0, s(3)));            // +10 and 3s → due
        assert!(!progress_due(9, 0, s(10)));           // <10 points → not yet
        assert!(!progress_due(50, 45, s(10)));         // only +5 → not yet
        assert!(!progress_due(30, 10, s(2)));          // +20 but <3s → throttled by time
        assert!(progress_due(100, 80, s(5)));          // big jump + enough time → due
        // saturating_add guards near the top.
        assert!(progress_due(100, 95, s(3)) == false); // +5 → not due even at 3s
    }

    #[test]
    fn agent_id_parses_bare_and_labelled_strictly() {
        // SentinelCtl agent_id prints just the id (long hex/decimal token).
        assert_eq!(parse_agent_id("  a1b2c3d4e5f60718  \n").as_deref(), Some("a1b2c3d4e5f60718"));
        // A canonical UUID is accepted.
        assert_eq!(
            parse_agent_id("01234567-89ab-cdef-0123-456789abcdef").as_deref(),
            Some("01234567-89ab-cdef-0123-456789abcdef")
        );
        // Labelled lines (sentinelctl summary style), exact label only.
        assert_eq!(parse_agent_id("Agent ID: a1b2c3d4e5f60718\nOther: x").as_deref(), Some("a1b2c3d4e5f60718"));
        assert_eq!(parse_agent_id("UUID = deadbeefdeadbeef12").as_deref(), Some("deadbeefdeadbeef12"));
        // A date on a line that merely CONTAINS "id" must NOT be taken as the id.
        assert!(parse_agent_id("Last ID update: 2024-10-10").is_none());
        assert!(parse_agent_id("Build ID: 2024-10-10").is_none());
        // Too-short value, or no id-looking token → None (never a bogus value).
        assert!(parse_agent_id("Agent ID: n/a").is_none());
        assert!(parse_agent_id("Agent ID: a1b2c3").is_none()); // < 16 chars
        assert!(parse_agent_id("not registered yet").is_none());
        assert!(parse_agent_id("").is_none());
    }

    #[test]
    fn install_response_parses_ready_and_withholds_token_when_not_ready() {
        let ready: InstallResponse = serde_json::from_str(
            r#"{"state":"READY","packageUrl":"https://x/p.exe","sha256":"abc",
                "fileName":"SentinelOneInstaller.exe","version":"24.1","siteToken":"secret-xyz"}"#,
        )
        .unwrap();
        assert_eq!(InstallState::parse(&ready.state), InstallState::Ready);
        assert_eq!(ready.package_url.as_deref(), Some("https://x/p.exe"));
        assert_eq!(ready.site_token.as_deref(), Some("secret-xyz"));
        // A non-READY response carries no package/token.
        let not_chosen: InstallResponse =
            serde_json::from_str(r#"{"state":"NOT_CHOSEN"}"#).unwrap();
        assert_eq!(InstallState::parse(&not_chosen.state), InstallState::NotChosen);
        assert!(not_chosen.package_url.is_none());
        assert!(not_chosen.site_token.is_none());
    }

    #[test]
    fn protection_status_json_never_leaks_a_token() {
        set_status(ProtectionStatus {
            state: "INSTALLING".to_string(),
            other_antivirus: Some("Norton".to_string()),
            ..Default::default()
        });
        let j = protection_status_json();
        assert!(j.contains("INSTALLING"));
        assert!(j.contains("Norton"));
        // The status object has no token field by construction.
        assert!(!j.to_lowercase().contains("token"));
    }
}
