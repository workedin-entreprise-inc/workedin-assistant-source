// Silent backup agent install (WP-517).
//
// When a company has Workedin Backup and Workedin Security protects this computer,
// the platform answers READY on this device's backup install endpoint with the
// backup provider's agent installer (Acronis' own address, on its data centre) and a
// registration token that also applies the company's backup plan. The Assistant
// downloads the installer, checks it is Acronis' (address, then signature), installs
// it silently with the privileged process, and reports the agent's id. The token is
// held in memory only: never logged or shown. The installer itself writes it into its
// logs, so they go to a private folder of ours and are deleted once the install is over
// (backup_logs.rs, WP-578); the platform revokes the token then too.
//
// It follows the security agent's install (install.rs, Security 17): the same
// elevated-only, single-flight worker, and it waits for that one — the platform only
// hands out the backup agent once the security agent protects the computer, and a poll
// never starts while the security agent is being installed. When the computer stops
// being protected, or the company's backup ends, the platform answers REMOVE and the
// Assistant removes the agent.
//
// Only our agent: a computer may already have Acronis of its own (the client's, or
// another IT provider's). An agent is ours when it's registered with the data centre
// the platform sends; one that isn't is never reported, installed over, or removed
// (the client's expert takes it off). The products our install added are recorded,
// and a removal takes off only those.

use hbb_common::{bail, log, ResultType};
use serde::Deserialize;
use serde_json::json;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use workedin_update::agent_signature;
use workedin_update::verify::Signature;

const DOWNLOAD_TIMEOUT_SECS: u64 = 300;
/// Spacing between polls while the agent isn't installed (or is being removed).
const BASE_POLL_SECS: u64 = 300; // 5 min
/// After a failed attempt, before trying again (the platform re-issues READY by then).
const FAILURE_BACKOFF_SECS: u64 = 900; // 15 min
/// Spacing between polls once backed up, so a later REMOVE is still noticed.
const PROTECTED_POLL_SECS: u64 = 1800; // 30 min
/// Acronis' web installer is ~20 MB (it fetches its parts as it installs).
const MAX_INSTALLER_BYTES: u64 = 512 * 1024 * 1024;
/// How long to wait for a fresh agent to write its id.
const AGENT_ID_WAIT_SECS: u64 = 180;
const AGENT_ID_POLL_SECS: u64 = 5;

/// The platform's backup install state. `Unknown` for any value we don't recognize,
/// so a newer state never triggers an install or a removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupState {
    Ready,
    InProgress,
    Protected,
    /// The agent is to come off this computer.
    Remove,
    /// Anything else (no backup, not ready, not chosen, waiting for protection, no
    /// seat, expert only, no installer): nothing to do this pass.
    Idle,
    Unknown,
}

impl BackupState {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "READY" => Self::Ready,
            "IN_PROGRESS" => Self::InProgress,
            "PROTECTED" => Self::Protected,
            "REMOVE" => Self::Remove,
            "NO_BACKUP" | "NOT_READY" | "NOT_CHOSEN" | "WAITING_FOR_PROTECTION" | "NO_SEAT"
            | "EXPERT_ONLY" | "NO_INSTALLER" => Self::Idle,
            _ => Self::Unknown,
        }
    }
}

/// The endpoint's reply. Deliberately NOT `Debug`/`Serialize`: the registration token
/// must never reach a log line or the UI.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupInstallResponse {
    state: String,
    #[serde(default)]
    installer_url: Option<String>,
    #[serde(default)]
    registration_token: Option<String>,
    #[serde(default)]
    server_url: Option<String>,
    // `fileName`/`version` aren't read: the on-disk name is fixed (INSTALLER_NAME).
}

/// What a poll should do, from the platform's state and whether the agent is here.
/// Pure, so the lifecycle is unit-testable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PollAction {
    /// Backed up: poll again at the relaxed cadence.
    Protected,
    /// The platform wants it here and it already is: report its id, never reinstall.
    AlreadyInstalled,
    /// Another Acronis agent (not registered with our data centre) is here: neither
    /// installed over nor reported as ours.
    ForeignAgent,
    Install,
    /// The platform thinks an install is under way, the agent isn't here, and this
    /// process didn't start one: a previous process's install was cut short.
    ReportInterrupted,
    /// Take the agent off (or report it gone).
    Remove,
    Idle,
}

/// Whose Acronis agent is on this computer, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgentHere {
    Absent,
    /// Registered with our data centre (or, when it says nowhere, installed by us).
    Ours,
    /// The client's own, another provider's, or one we can't tell is ours.
    Foreign,
}

/// Whose agent is here, from whether its service exists, the data centre it says it's
/// registered with, our data centres (comma-separated hosts), and whether our install
/// left records. Pure.
fn whose_agent(service_present: bool, registered_with: Option<&str>, our_hosts: &str, recorded: bool) -> AgentHere {
    if !service_present {
        return AgentHere::Absent;
    }
    match registered_with.and_then(host_of) {
        Some(host) if host_listed(&host, our_hosts) => AgentHere::Ours,
        Some(_) => AgentHere::Foreign,
        None if recorded => AgentHere::Ours,
        None => AgentHere::Foreign,
    }
}

/// The host of an address (`https://host[:port][/path]`, scheme optional), lowercase.
/// Pure.
fn host_of(address: &str) -> Option<String> {
    let a = address.trim();
    let a = a.split_once("://").map_or(a, |(_, rest)| rest);
    let host = a.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.split(':').next()?.trim_end_matches('.');
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn host_listed(host: &str, hosts: &str) -> bool {
    hosts.split(',').map(str::trim).any(|h| !h.is_empty() && h.eq_ignore_ascii_case(host))
}

fn decide(state: BackupState, here: AgentHere, install_attempted: bool) -> PollAction {
    match (state, here) {
        (BackupState::Protected, _) => PollAction::Protected,
        (BackupState::Remove, _) => PollAction::Remove,
        (BackupState::Ready | BackupState::InProgress, AgentHere::Ours) => PollAction::AlreadyInstalled,
        (BackupState::Ready | BackupState::InProgress, AgentHere::Foreign) => PollAction::ForeignAgent,
        (BackupState::Ready, AgentHere::Absent) => PollAction::Install,
        (BackupState::InProgress, AgentHere::Absent) if !install_attempted => PollAction::ReportInterrupted,
        _ => PollAction::Idle,
    }
}

// --- Poll entry (called from the heartbeat) --------------------------------

static IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static NEXT_POLL_MS: AtomicU64 = AtomicU64::new(0);
static INSTALL_ATTEMPTED: AtomicBool = AtomicBool::new(false);

/// Whether a backup agent install or removal is running here, so the Assistant
/// doesn't update itself in the middle of it.
pub fn busy() -> bool {
    IN_PROGRESS.load(Ordering::SeqCst)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn defer_poll(secs: u64) {
    NEXT_POLL_MS.store(now_ms().saturating_add(secs.saturating_mul(1000)), Ordering::SeqCst);
}

/// Windows only, as the security agent's install (WP-283). macOS follows the Mac
/// Assistant (WP-291); Linux has no Assistant install.
pub const SELF_INSTALL_SUPPORTED: bool = cfg!(windows);

/// One backup poll pass, safe to call on every heartbeat tick: elevated process only,
/// never concurrently with itself nor with the security agent's install, at its own
/// cadence. The work runs on a worker thread.
pub fn poll_once() {
    if !SELF_INSTALL_SUPPORTED {
        return;
    }
    if !crate::platform::is_root()
        || !(crate::workedin::is_logged_in() || crate::workedin::is_paired())
    {
        return;
    }
    let (Some(os), Some(arch)) = (super::install::os_param(), super::install::arch_param()) else {
        return;
    };
    if now_ms() < NEXT_POLL_MS.load(Ordering::SeqCst) || super::install::busy() {
        return;
    }
    if IN_PROGRESS.swap(true, Ordering::SeqCst) {
        return;
    }
    defer_poll(BASE_POLL_SECS);
    std::thread::spawn(move || {
        let result = std::panic::catch_unwind(|| run_poll(os, arch));
        IN_PROGRESS.store(false, Ordering::SeqCst);
        match result {
            Ok(Err(e)) => {
                log::debug!("workedin backup poll: {e}");
                // Support sees why it stopped asking (a 401, a 503...), never the URL.
                log_change(&format!("failed ({})", failure_summary(&e.to_string())));
                defer_poll(FAILURE_BACKOFF_SECS);
            }
            Err(_) => {
                log::debug!("workedin backup poll panicked");
                log_change("failed (panicked)");
                defer_poll(FAILURE_BACKOFF_SECS);
            }
            Ok(Ok(())) => {}
        }
    });
}

fn run_poll(os: &str, arch: &str) -> ResultType<()> {
    // No install runs now (single flight): an earlier one cut short may have left its logs.
    super::backup_logs::remove_leftovers();
    let body = crate::workedin::api::backup_install_status(os, arch)?;
    let resp: BackupInstallResponse = serde_json::from_str(&body)?;
    let state = BackupState::parse(&resp.state);
    log_state(&resp.state);
    // Our data centre: the one the platform sent, else the ones this build allows.
    let our_hosts = resp
        .server_url
        .as_deref()
        .filter(|s| server_allowed(s))
        .and_then(host_of)
        .unwrap_or_else(|| ACRONIS_HOSTS.to_string());
    let recorded = load_our_products();
    let here = whose_agent(agent_present(), registered_data_centre().as_deref(), &our_hosts, !recorded.is_empty());
    match decide(state, here, INSTALL_ATTEMPTED.load(Ordering::SeqCst)) {
        PollAction::Protected => {
            if here == AgentHere::Ours {
                remember_verified_agent();
            }
            defer_poll(PROTECTED_POLL_SECS)
        }
        PollAction::AlreadyInstalled => finalize_installed(false),
        PollAction::ForeignAgent => {
            log::warn!("workedin backup: another Acronis agent is installed here, not installing ours");
            fail(FOREIGN_AGENT_REASON);
        }
        PollAction::Install => {
            let (Some(url), Some(token), Some(server)) = (
                resp.installer_url.as_deref(),
                resp.registration_token.as_deref(),
                resp.server_url.as_deref(),
            ) else {
                bail!("backup READY but installer/token fields were missing");
            };
            install_ready(url, token, server);
        }
        PollAction::ReportInterrupted => {
            INSTALL_ATTEMPTED.store(true, Ordering::SeqCst);
            report(&json!({ "state": "FAILED", "interrupted": true }));
            defer_poll(0);
        }
        PollAction::Remove => remove(here, &recorded),
        PollAction::Idle => {}
    }
    Ok(())
}

/// The poll's last outcome, logged at info when it changes (support reads why a computer
/// isn't backed up yet: NOT_CHOSEN, WAITING_FOR_PROTECTION, NO_SEAT, failed (HTTP 401)...),
/// not on every poll.
static LAST_STATE: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

fn log_state(state: &str) {
    // The server's text: logged capped, as the platform trims what it stores.
    let state: String = state.chars().take(64).collect();
    log_change(&format!("state={state}"));
}

fn log_change(outcome: &str) {
    let mut last = LAST_STATE.lock().unwrap_or_else(|e| e.into_inner());
    if state_changed(&last, outcome) {
        log::info!("workedin backup poll: {outcome}");
        *last = outcome.to_string();
    } else {
        log::debug!("workedin backup poll: {outcome}");
    }
}

/// A failed poll, safe to log at info: the HTTP status when the platform answered
/// (`device_key_reply`'s "... failed (401 Unauthorized)"), else only that there was no
/// usable answer. The error's own text carries the path and query, and a transport
/// error the URL, so neither is kept. Pure.
fn failure_summary(error: &str) -> String {
    error
        .rfind(" failed (")
        .map(|i| &error[i + " failed (".len()..])
        .and_then(|rest| rest.get(..3))
        .filter(|code| code.bytes().all(|b| b.is_ascii_digit()))
        .map(|code| format!("HTTP {code}"))
        .unwrap_or_else(|| "no usable answer".to_string())
}

/// Whether the platform's answer differs from the last one logged. Pure.
fn state_changed(last: &str, state: &str) -> bool {
    !last.eq_ignore_ascii_case(state)
}

/// Report progress/outcome, best effort: the next poll covers a lost report.
fn report(body: &serde_json::Value) {
    if let Err(e) = crate::workedin::api::backup_install_result(body) {
        log::debug!("workedin backup result report failed: {e}");
    }
}

fn fail(reason: &str) {
    report(&json!({ "state": "FAILED", "reason": reason }));
    defer_poll(FAILURE_BACKOFF_SECS);
}

// --- Install ----------------------------------------------------------------

/// Shown to the owner on the web when the installer wasn't run.
const UNEXPECTED_SOURCE_REASON: &str = "The backup agent installer's address isn't the backup \
    provider's, so it wasn't downloaded. It is tried again automatically.";
const UNTRUSTED_INSTALLER_REASON: &str = "The backup agent installer we received isn't signed by \
    Acronis, so it wasn't run. It is tried again automatically.";
const FOREIGN_AGENT_REASON: &str = "Another Acronis backup is already installed on this computer; \
    your expert needs to remove it before Workedin Backup can be installed.";
const UNVERIFIED_INSTALLER_REASON: &str = "The backup agent installer's signature couldn't be \
    checked on this computer, so it wasn't run. It is tried again automatically.";
const PRIVATE_LOGS_REASON: &str = "A private folder for the backup agent installer's logs couldn't \
    be prepared on this computer, so it wasn't run. It is tried again automatically.";

fn install_ready(url: &str, token: &str, server: &str) {
    INSTALL_ATTEMPTED.store(true, Ordering::SeqCst);
    if !agent_signature::package_url_allowed(url, ACRONIS_HOSTS, agent_signature::ACRONIS_INSTALLER_PATH)
        || !server_allowed(server)
    {
        log::warn!("workedin backup: refused the installer, its address isn't the backup provider's");
        fail(UNEXPECTED_SOURCE_REASON);
        return;
    }
    let bytes = match download(url) {
        Ok(b) => b,
        Err(e) => {
            // Never started: the platform keeps READY and we retry after the backoff.
            log::debug!("workedin backup: download failed: {e}");
            defer_poll(FAILURE_BACKOFF_SECS);
            return;
        }
    };
    let staged = match super::install::stage_installer(&bytes, INSTALLER_NAME) {
        Ok(s) => s,
        Err(reason) => {
            fail(&reason);
            return;
        }
    };
    drop(bytes);
    if let Some(reason) = refusal(&check_publisher(&staged.path)) {
        staged.remove();
        fail(reason);
        return;
    }
    // The installer logs the token: into a folder only SYSTEM and administrators reach.
    let logs = match super::backup_logs::prepare(staged.dir()) {
        Ok(dir) => dir,
        Err(e) => {
            log::warn!("workedin backup: {e}, not installing");
            staged.remove();
            fail(PRIVATE_LOGS_REASON);
            return;
        }
    };
    report(&installing());
    log::info!("workedin backup: installer signed by Acronis, installing");
    let before = acronis_products(&uninstall_entries());
    let started = std::time::SystemTime::now();
    let exit = run_installer(&staged.path, token, server, &logs);
    // Over either way: its logs go (a failure's kept for support without the token).
    super::backup_logs::finish(&logs, token, !installed(&exit), started);
    match exit {
        InstallerExit::Installed | InstallerExit::RebootNeeded => {
            record_our_products(&before);
            finalize_installed(true)
        }
        InstallerExit::Busy => {
            report(&json!({ "state": "FAILED", "reason": "Another installation is in progress; \
                the backup agent installs shortly. (code 1618)" }));
            defer_poll(BASE_POLL_SECS);
        }
        InstallerExit::Failed(reason) => fail(&reason),
    }
    // The staged folder is kept, as for the security agent: an installer may hand over to a
    // process that keeps using its files after it exits. It holds no secret once its logs
    // are gone (the token is an argument), and the system reclaims its temp folder.
}

/// After the installer ran: report the agent's id, which the platform matches with
/// the agent in the company's backup account.
fn finalize_installed(fresh: bool) {
    match read_agent_id(fresh) {
        Some(id) => {
            report(&json!({ "state": "INSTALLED", "agentId": id }));
            defer_poll(PROTECTED_POLL_SECS);
        }
        None => fail("The backup agent is installed but hasn't registered yet; it is checked again \
            automatically."),
    }
}

fn http() -> ResultType<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(DOWNLOAD_TIMEOUT_SECS))
        .no_gzip()
        // The platform hands out the versioned file itself: a redirect elsewhere is refused.
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

fn download(url: &str) -> ResultType<Vec<u8>> {
    use std::io::Read;
    let resp = match http()?.get(url).header("Accept-Encoding", "identity").send() {
        Ok(r) => r,
        Err(_) => bail!("could not download the backup agent installer"),
    };
    if !resp.status().is_success() {
        bail!("the backup agent installer download was refused ({})", resp.status().as_u16());
    }
    let total = resp.content_length().filter(|&t| t > 0 && t <= MAX_INSTALLER_BYTES);
    report(&downloading(0));
    let mut buf: Vec<u8> = Vec::with_capacity(total.map(|t| t.min(32 * 1024 * 1024) as usize).unwrap_or(0));
    let mut reader = resp.take(MAX_INSTALLER_BYTES + 1);
    let mut chunk = [0u8; 65536];
    let (mut last_pct, mut last_report) = (0u8, Instant::now());
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => bail!("the backup agent installer download was interrupted"),
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() as u64 > MAX_INSTALLER_BYTES {
            bail!("the backup agent installer is unexpectedly large");
        }
        if let Some(total) = total {
            let pct = ((buf.len() as u64 * 100 / total).min(99)) as u8;
            if super::install::progress_due(pct, last_pct, last_report.elapsed()) {
                report(&downloading(pct));
                last_pct = pct;
                last_report = Instant::now();
            }
        }
    }
    report(&downloading(100));
    Ok(buf)
}

/// The platform's DOWNLOADING report: its Devices row shows the % (WP-572).
fn downloading(progress: u8) -> serde_json::Value {
    json!({ "state": "DOWNLOADING", "progress": progress })
}

/// Sent once the installer is verified, right before it runs: the row moves to INSTALLING.
fn installing() -> serde_json::Value {
    json!({ "state": "INSTALLING" })
}

// ----- Whose installer it is -------------------------------------------------
//
// The platform's reply carries no checksum (the installer is Acronis' own download),
// so the check is the address (Acronis' data centre, its download folder) and the
// signature: Windows finds it validly signed, with no revoked certificate, by Acronis'
// pinned certificate, issued by the pinned DigiCert CA under the pinned root. A build
// can replace the pins (`WORKEDIN_ACRONIS_*`, comma-separated for a rollover).

const ACRONIS_HOSTS: &str = match option_env!("WORKEDIN_ACRONIS_HOSTS") {
    Some(s) => s,
    None => agent_signature::ACRONIS_HOSTS,
};
#[cfg(windows)]
const ACRONIS_SIGNER: &str = match option_env!("WORKEDIN_ACRONIS_SIGNER") {
    Some(s) => s,
    None => agent_signature::ACRONIS_SIGNER,
};
#[cfg(windows)]
const ACRONIS_SIGNER_THUMBPRINTS: &str = match option_env!("WORKEDIN_ACRONIS_SIGNER_THUMBPRINTS") {
    Some(s) => s,
    None => agent_signature::ACRONIS_SIGNER_THUMBPRINTS,
};
#[cfg(windows)]
const ACRONIS_REGISTRATIONS: &str = match option_env!("WORKEDIN_ACRONIS_REGISTRATIONS") {
    Some(s) => s,
    None => agent_signature::ACRONIS_REGISTRATIONS,
};
#[cfg(windows)]
const ACRONIS_ISSUER_KEY_IDS: &str = match option_env!("WORKEDIN_ACRONIS_ISSUER_KEY_IDS") {
    Some(s) => s,
    None => agent_signature::ACRONIS_ISSUER_KEY_IDS,
};
#[cfg(windows)]
const ACRONIS_ROOT_THUMBPRINTS: &str = match option_env!("WORKEDIN_ACRONIS_ROOT_THUMBPRINTS") {
    Some(s) => s,
    None => agent_signature::ACRONIS_ROOT_THUMBPRINTS,
};

const INSTALLER_NAME: &str = "BackupAgentInstaller.exe";

/// The agent registers with the data centre the installer came from: https, one of
/// the allowed hosts, nothing else.
fn server_allowed(server: &str) -> bool {
    let trimmed = server.trim_end_matches('/');
    agent_signature::package_url_allowed(&format!("{trimmed}/"), ACRONIS_HOSTS, "/")
        && !trimmed[8..].contains('/')
}

#[cfg(windows)]
fn check_publisher(path: &std::path::Path) -> Signature {
    let pin = agent_signature::windows_pin(ACRONIS_SIGNER, ACRONIS_SIGNER_THUMBPRINTS, "")
        .with_registrations(ACRONIS_REGISTRATIONS);
    let issuer = agent_signature::IssuerPin::new(ACRONIS_ISSUER_KEY_IDS, ACRONIS_ROOT_THUMBPRINTS);
    let (hresult, chain) = super::wintrust::verify(path);
    if let Some(verdict) = agent_signature::trust_result(hresult) {
        return verdict;
    }
    agent_signature::windows_chain_signature(&chain, &pin, &issuer)
}

#[cfg(not(windows))]
fn check_publisher(_path: &std::path::Path) -> Signature {
    Signature::Unknown("no installer signature check on this platform".to_string())
}

/// `--workedin-check-backup-installer <file>`: the same check the service runs before
/// installing, on a file. Exit code 0 = Acronis', 1 = not, 2 = couldn't check.
pub fn check_installer_file(path: &str) -> i32 {
    let (code, what) = match check_publisher(std::path::Path::new(path)) {
        Signature::Ours => (0, "signed by Acronis: it would be run".to_string()),
        Signature::NotOurs(why) => (1, format!("refused, not Acronis': {why}")),
        Signature::Unknown(why) => (2, format!("refused, couldn't be checked: {why}")),
    };
    println!("{what}");
    code
}

fn refusal(signature: &Signature) -> Option<&'static str> {
    match signature {
        Signature::Ours => None,
        Signature::NotOurs(why) => {
            log::warn!("workedin backup: refused the installer, it isn't Acronis': {why}");
            Some(UNTRUSTED_INSTALLER_REASON)
        }
        Signature::Unknown(why) => {
            log::warn!("workedin backup: refused the installer, its signature couldn't be checked: {why}");
            Some(UNVERIFIED_INSTALLER_REASON)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InstallerExit {
    Installed,
    RebootNeeded,
    Busy,
    Failed(String),
}

/// Whether the agent went on. Pure.
fn installed(exit: &InstallerExit) -> bool {
    matches!(exit, InstallerExit::Installed | InstallerExit::RebootNeeded)
}

/// Acronis' installer exit codes are Windows Installer's. Pure.
fn installer_exit(code: i32) -> InstallerExit {
    match code {
        0 => InstallerExit::Installed,
        3010 | 1641 => InstallerExit::RebootNeeded,
        1618 => InstallerExit::Busy,
        other => InstallerExit::Failed(format!("The backup agent installer reported an error (code {other}).")),
    }
}

/// Run the staged, checked installer: quiet, registered with the token, which also
/// applies the company's backup plan, its logs into `log_dir` (backup_logs.rs). Do NOT
/// log the arguments.
#[cfg(windows)]
fn run_installer(path: &std::path::Path, token: &str, server: &str, log_dir: &std::path::Path) -> InstallerExit {
    let status = std::process::Command::new(path)
        .args(["--quiet", "--registration", "by-token", "--reg-token"])
        .arg(token)
        .arg("--reg-address")
        .arg(server.trim_end_matches('/'))
        .arg(log_dir_arg(log_dir))
        .status();
    match status {
        Ok(s) => installer_exit(s.code().unwrap_or(-1)),
        Err(_) => InstallerExit::Failed("Couldn't start the backup agent installer.".to_string()),
    }
}

/// Acronis' documented `--log-dir=<path>`. Pure.
#[cfg(any(windows, test))]
fn log_dir_arg(log_dir: &std::path::Path) -> String {
    format!("--log-dir={}", log_dir.display())
}

#[cfg(not(windows))]
fn run_installer(_path: &std::path::Path, _token: &str, _server: &str, _log_dir: &std::path::Path) -> InstallerExit {
    InstallerExit::Failed("The backup agent installs by itself only on Windows.".to_string())
}

// --- The installed agent (Windows registry) ---------------------------------

/// The agent's machine manager service.
#[cfg(windows)]
const AGENT_SERVICE_KEY: &str = r"SYSTEM\CurrentControlSet\Services\MMS";
/// Where the agent keeps the id it registered with (the backup account's resource
/// `agent_id`), in the order tried.
#[cfg(windows)]
const AGENT_ID_VALUES: &[(&str, &str)] = &[
    (r"SOFTWARE\Acronis\BackupAndRecovery\Settings\MachineManager", "MMSCurrentMachineID"),
    (r"SOFTWARE\Acronis\BackupAndRecovery\Settings\MachineManager", "InstanceID"),
];

#[cfg(windows)]
fn agent_present() -> bool {
    winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(AGENT_SERVICE_KEY)
        .is_ok()
}

#[cfg(not(windows))]
fn agent_present() -> bool {
    false
}

/// Where the agent keeps the data centre it's registered with (the address its
/// installer was given), e.g. `https://ca02-cloud.acronis.com`.
#[cfg(windows)]
const DATA_CENTRE_VALUE: (&str, &str) = (r"SOFTWARE\Acronis\Global", "DefaultDataCenterAddress");

#[cfg(windows)]
fn registered_data_centre() -> Option<String> {
    let (key, value) = DATA_CENTRE_VALUE;
    let v: String = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(key)
        .ok()?
        .get_value(value)
        .ok()?;
    Some(v).filter(|v| !v.trim().is_empty())
}

#[cfg(not(windows))]
fn registered_data_centre() -> Option<String> {
    None
}

// --- What our install added (HKLM, written only by administrators and SYSTEM) ------

/// The Windows Installer product codes that our install added, `;`-separated.
#[cfg(windows)]
const OUR_PRODUCTS_VALUE: &str = "AgentProducts";

#[cfg(windows)]
fn records_key() -> String {
    format!(r"SOFTWARE\{}\Backup", crate::get_app_name())
}

#[cfg(windows)]
fn load_our_products() -> Vec<String> {
    let v: String = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(records_key())
        .and_then(|k| k.get_value(OUR_PRODUCTS_VALUE))
        .unwrap_or_default();
    parse_products(&v)
}

#[cfg(not(windows))]
fn load_our_products() -> Vec<String> {
    Vec::new()
}

#[cfg(windows)]
fn save_our_products(products: &[String]) -> bool {
    let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    let Ok((key, _)) = hklm.create_subkey(records_key()) else {
        return false;
    };
    if products.is_empty() {
        return key.delete_value(OUR_PRODUCTS_VALUE).is_ok() || load_our_products().is_empty();
    }
    key.set_value(OUR_PRODUCTS_VALUE, &products.join(";")).is_ok()
}

#[cfg(not(windows))]
fn save_our_products(_products: &[String]) -> bool {
    true
}

/// The id of the agent the platform found in the company's backup account (it
/// answered PROTECTED): an agent we didn't record installing is ours to remove only if
/// it's that one.
#[cfg(windows)]
const VERIFIED_AGENT_VALUE: &str = "VerifiedAgentId";

#[cfg(windows)]
fn verified_agent() -> Option<String> {
    let v: String = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(records_key())
        .and_then(|k| k.get_value(VERIFIED_AGENT_VALUE))
        .ok()?;
    parse_agent_id(&v)
}

#[cfg(not(windows))]
fn verified_agent() -> Option<String> {
    None
}

#[cfg(windows)]
fn save_verified_agent(id: Option<&str>) -> bool {
    let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    let Ok((key, _)) = hklm.create_subkey(records_key()) else {
        return false;
    };
    match id {
        Some(id) => key.set_value(VERIFIED_AGENT_VALUE, &id.to_string()).is_ok(),
        None => key.delete_value(VERIFIED_AGENT_VALUE).is_ok() || verified_agent().is_none(),
    }
}

#[cfg(not(windows))]
fn save_verified_agent(_id: Option<&str>) -> bool {
    true
}

/// PROTECTED: the platform found this agent in the company's account. Remember it.
fn remember_verified_agent() {
    let Some(id) = read_agent_id(false) else { return };
    if verified_agent().as_deref() != Some(id.as_str()) && !save_verified_agent(Some(&id)) {
        log::warn!("workedin backup: couldn't record the verified backup agent");
    }
}

/// After our installer ran: add the products it installed (there now, not before) to
/// the records, which a removal takes off and nothing else.
fn record_our_products(before: &[String]) {
    let added = added_products(before, &acronis_products(&uninstall_entries()));
    let mut ours = load_our_products();
    for p in added {
        if !ours.iter().any(|o| o.eq_ignore_ascii_case(&p)) {
            ours.push(p);
        }
    }
    if !save_our_products(&ours) {
        log::warn!("workedin backup: couldn't record the backup agent's products");
    }
}

/// Product codes, `;`-separated, braces kept, uppercase. Pure.
fn parse_products(value: &str) -> Vec<String> {
    value
        .split(';')
        .map(str::trim)
        .filter(|p| is_product_code(p))
        .map(str::to_ascii_uppercase)
        .collect()
}

/// The products present after that weren't before. Pure.
fn added_products(before: &[String], after: &[String]) -> Vec<String> {
    after
        .iter()
        .filter(|a| !before.iter().any(|b| b.eq_ignore_ascii_case(a)))
        .map(|a| a.to_ascii_uppercase())
        .collect()
}

#[cfg(windows)]
fn read_agent_id_once() -> Option<String> {
    let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    AGENT_ID_VALUES.iter().find_map(|(key, value)| {
        let v: String = hklm.open_subkey(key).ok()?.get_value(value).ok()?;
        parse_agent_id(&v)
    })
}

#[cfg(not(windows))]
fn read_agent_id_once() -> Option<String> {
    None
}

fn read_agent_id(wait: bool) -> Option<String> {
    let deadline = Instant::now() + Duration::from_secs(if wait { AGENT_ID_WAIT_SECS } else { 0 });
    loop {
        if let Some(id) = read_agent_id_once() {
            return Some(id);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_secs(AGENT_ID_POLL_SECS));
    }
}

/// A canonical UUID, braces and case aside. Pure.
pub fn parse_agent_id(value: &str) -> Option<String> {
    let v = value.trim().trim_start_matches('{').trim_end_matches('}');
    let groups: Vec<&str> = v.split('-').collect();
    let shape = [8, 4, 4, 4, 12];
    (groups.len() == 5
        && groups.iter().zip(shape).all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit())))
    .then(|| v.to_ascii_uppercase())
}

// --- Removal ------------------------------------------------------------------

/// What a removal takes off. Pure.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Removal {
    /// Nothing of ours is here (another provider's agent is left alone).
    Nothing,
    Uninstall(Vec<String>),
}

/// From whose agent is here, the products our install recorded, the Acronis products
/// installed, and whether the agent here is the one the platform verified in the
/// company's account: ours only. Without records (an agent that was here before us),
/// every Acronis product, but only for an agent registered with our data centre AND
/// verified as the company's: a data centre is shared by every Acronis partner.
fn removal_plan(here: AgentHere, recorded: &[String], installed: &[String], verified: bool) -> Removal {
    let still_here: Vec<String> = installed
        .iter()
        .filter(|i| recorded.iter().any(|r| r.eq_ignore_ascii_case(i)))
        .cloned()
        .collect();
    let products = match here {
        AgentHere::Foreign => Vec::new(),
        AgentHere::Ours if recorded.is_empty() && verified => installed.to_vec(),
        AgentHere::Ours if recorded.is_empty() => Vec::new(),
        AgentHere::Ours | AgentHere::Absent => still_here,
    };
    if products.is_empty() {
        Removal::Nothing
    } else {
        Removal::Uninstall(products)
    }
}

/// Take our agent off, quietly, without a restart, and report REMOVED once nothing of
/// ours is left. Another provider's agent is never touched: for our part it's removed.
fn remove(here: AgentHere, recorded: &[String]) {
    if here == AgentHere::Foreign {
        log::info!("workedin backup: the Acronis agent here isn't ours, leaving it");
    }
    let verified = matches!((read_agent_id(false), verified_agent()), (Some(here_id), Some(ok)) if here_id == ok);
    if let Removal::Uninstall(products) = removal_plan(here, recorded, &acronis_products(&uninstall_entries()), verified) {
        log::info!("workedin backup: removing the backup agent");
        if let Err(reason) = uninstall(&products) {
            log::warn!("workedin backup: removal failed: {reason}");
            defer_poll(FAILURE_BACKOFF_SECS);
            return;
        }
        let left = acronis_products(&uninstall_entries());
        if products.iter().any(|p| left.iter().any(|l| l.eq_ignore_ascii_case(p))) {
            log::warn!("workedin backup: the agent is still here after its removal");
            defer_poll(FAILURE_BACKOFF_SECS);
            return;
        }
    }
    if !(save_our_products(&[]) && save_verified_agent(None)) {
        log::warn!("workedin backup: couldn't clear the backup agent's records");
    }
    report(&json!({ "state": "REMOVED" }));
}

/// Windows Installer product codes of the Acronis products installed. Pure over the
/// uninstall entries read (key name, publisher, is-MSI).
fn acronis_products(entries: &[(String, String, bool)]) -> Vec<String> {
    entries
        .iter()
        .filter(|(key, publisher, msi)| {
            *msi && publisher.to_ascii_lowercase().contains("acronis") && is_product_code(key)
        })
        .map(|(key, _, _)| key.to_ascii_uppercase())
        .collect()
}

/// A Windows Installer product code: `{` 36 hex digits and dashes `}`. Pure.
fn is_product_code(key: &str) -> bool {
    key.len() == 38
        && key.starts_with('{')
        && key.ends_with('}')
        && key[1..37].bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// The uninstall entries (key name, publisher, is-MSI), both registry views.
#[cfg(windows)]
fn uninstall_entries() -> Vec<(String, String, bool)> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};
    let hklm = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut entries = Vec::new();
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        let Ok(root) = hklm.open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | view,
        ) else {
            continue;
        };
        for name in root.enum_keys().flatten() {
            let Ok(k) = root.open_subkey(&name) else { continue };
            let publisher: String = k.get_value("Publisher").unwrap_or_default();
            let msi: u32 = k.get_value("WindowsInstaller").unwrap_or(0);
            entries.push((name, publisher, msi == 1));
        }
    }
    entries
}

#[cfg(not(windows))]
fn uninstall_entries() -> Vec<(String, String, bool)> {
    Vec::new()
}

#[cfg(windows)]
fn uninstall(products: &[String]) -> Result<(), String> {
    for product in products {
        // REMOVE=ALL DELETE_ALL_SETTINGS=1, as Acronis documents: on the real 26.11 agent, removing its
        // MSI ("Cyber Protect") this way also took off its main entry ("Acronis Cyber Protect", whose
        // own uninstaller is AcronisUninstaller.exe) and its services; no other uninstaller is run.
        let status = std::process::Command::new("msiexec")
            .args([
                "/x",
                product.as_str(),
                "/qn",
                "/norestart",
                "REBOOT=ReallySuppress",
                "REMOVE=ALL",
                "DELETE_ALL_SETTINGS=1",
            ])
            .status()
            .map_err(|e| format!("couldn't start msiexec: {e}"))?;
        // 1605: already gone (another product's removal took it with it).
        match status.code() {
            Some(0 | 1605 | 3010 | 1641) => {}
            other => return Err(format!("msiexec /x {product} exited with {other:?}")),
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn uninstall(_products: &[String]) -> Result<(), String> {
    Err("removal is only supported on Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_state_and_ignores_unknown_ones() {
        assert_eq!(BackupState::parse("ready"), BackupState::Ready);
        assert_eq!(BackupState::parse("REMOVE"), BackupState::Remove);
        assert_eq!(BackupState::parse("WAITING_FOR_PROTECTION"), BackupState::Idle);
        assert_eq!(BackupState::parse("SOMETHING_NEW"), BackupState::Unknown);
    }

    #[test]
    fn installs_only_when_ready_and_absent() {
        use AgentHere::*;
        assert_eq!(decide(BackupState::Ready, Absent, false), PollAction::Install);
        assert_eq!(decide(BackupState::Ready, Ours, false), PollAction::AlreadyInstalled);
        assert_eq!(decide(BackupState::InProgress, Ours, true), PollAction::AlreadyInstalled);
        assert_eq!(decide(BackupState::InProgress, Absent, false), PollAction::ReportInterrupted);
        assert_eq!(decide(BackupState::InProgress, Absent, true), PollAction::Idle);
        assert_eq!(decide(BackupState::Protected, Ours, true), PollAction::Protected);
        assert_eq!(decide(BackupState::Remove, Ours, true), PollAction::Remove);
        assert_eq!(decide(BackupState::Idle, Absent, false), PollAction::Idle);
        assert_eq!(decide(BackupState::Unknown, Absent, false), PollAction::Idle);
    }

    #[test]
    fn another_providers_agent_is_neither_installed_over_nor_reported() {
        use AgentHere::*;
        assert_eq!(decide(BackupState::Ready, Foreign, false), PollAction::ForeignAgent);
        assert_eq!(decide(BackupState::InProgress, Foreign, true), PollAction::ForeignAgent);
        assert_eq!(decide(BackupState::Remove, Foreign, false), PollAction::Remove);
        assert_eq!(decide(BackupState::Idle, Foreign, false), PollAction::Idle);
    }

    const CA02: &str = "ca02-cloud.acronis.com";

    #[test]
    fn an_agent_is_ours_only_when_registered_with_our_data_centre() {
        use AgentHere::*;
        // As the real 26.11 agent writes it.
        assert_eq!(whose_agent(true, Some("https://ca02-cloud.acronis.com"), CA02, false), Ours);
        assert_eq!(whose_agent(true, Some("https://CA02-cloud.acronis.com:443/"), CA02, false), Ours);
        assert_eq!(whose_agent(true, Some("https://us5-cloud.acronis.com"), CA02, false), Foreign);
        assert_eq!(whose_agent(true, Some("https://us5-cloud.acronis.com"), CA02, true), Foreign);
        assert_eq!(whose_agent(true, Some("https://ca02-cloud.acronis.com.evil.example"), CA02, false), Foreign);
        // Says nowhere: ours only if our install left records.
        assert_eq!(whose_agent(true, None, CA02, true), Ours);
        assert_eq!(whose_agent(true, None, CA02, false), Foreign);
        assert_eq!(whose_agent(false, Some("https://ca02-cloud.acronis.com"), CA02, true), Absent);
        assert_eq!(whose_agent(false, None, CA02, false), Absent);
        // Several data centres allowed by the build.
        assert_eq!(whose_agent(true, Some("https://eu2-cloud.acronis.com"), "ca02-cloud.acronis.com, eu2-cloud.acronis.com", false), Ours);
    }

    #[test]
    fn reads_the_host_of_an_address() {
        assert_eq!(host_of("https://ca02-cloud.acronis.com").as_deref(), Some(CA02));
        assert_eq!(host_of(" ca02-cloud.acronis.com/x ").as_deref(), Some(CA02));
        assert_eq!(host_of("https://user@CA02-cloud.acronis.com.:443").as_deref(), Some(CA02));
        assert_eq!(host_of("https://"), None);
        assert_eq!(host_of(""), None);
    }

    const OURS_A: &str = "{AAAAAAAA-2222-3333-4444-555555555555}";
    const OURS_B: &str = "{BBBBBBBB-2222-3333-4444-555555555555}";
    const THEIRS: &str = "{CCCCCCCC-2222-3333-4444-555555555555}";

    fn codes(c: &[&str]) -> Vec<String> {
        c.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn removes_only_the_products_our_install_added() {
        let installed = codes(&[OURS_A, OURS_B, THEIRS]);
        assert_eq!(
            removal_plan(AgentHere::Ours, &codes(&[OURS_A, OURS_B]), &installed, false),
            Removal::Uninstall(codes(&[OURS_A, OURS_B]))
        );
        // Recorded, but one already gone: only what's still here.
        assert_eq!(
            removal_plan(AgentHere::Ours, &codes(&[OURS_A, OURS_B]), &codes(&[OURS_B, THEIRS]), false),
            Removal::Uninstall(codes(&[OURS_B]))
        );
        // Our leftovers with the agent's service already gone.
        assert_eq!(
            removal_plan(AgentHere::Absent, &codes(&[OURS_A]), &installed, false),
            Removal::Uninstall(codes(&[OURS_A]))
        );
        assert_eq!(removal_plan(AgentHere::Absent, &[], &installed, true), Removal::Nothing);
    }

    #[test]
    fn without_records_removes_only_the_agent_verified_in_the_companys_account() {
        let installed = codes(&[OURS_A, THEIRS]);
        assert_eq!(removal_plan(AgentHere::Ours, &[], &installed, true), Removal::Uninstall(installed.clone()));
        // On our data centre but never found in the company's account: another partner's.
        assert_eq!(removal_plan(AgentHere::Ours, &[], &installed, false), Removal::Nothing);
        assert_eq!(removal_plan(AgentHere::Foreign, &[], &installed, true), Removal::Nothing);
        assert_eq!(removal_plan(AgentHere::Ours, &[], &[], true), Removal::Nothing);
    }

    #[test]
    fn never_removes_another_providers_agent() {
        // Even our records don't make a re-registered agent ours to take off.
        assert_eq!(
            removal_plan(AgentHere::Foreign, &codes(&[OURS_A]), &codes(&[OURS_A, THEIRS]), true),
            Removal::Nothing
        );
    }

    #[test]
    fn records_what_the_install_added() {
        let before = codes(&[THEIRS]);
        let after = codes(&[THEIRS, OURS_A, &OURS_B.to_ascii_lowercase()]);
        assert_eq!(added_products(&before, &after), codes(&[OURS_A, OURS_B]));
        assert_eq!(added_products(&after, &after), Vec::<String>::new());
        assert_eq!(
            parse_products(&format!("{OURS_A};{} ; not-a-code;", OURS_B.to_ascii_lowercase())),
            codes(&[OURS_A, OURS_B])
        );
        assert_eq!(parse_products(""), Vec::<String>::new());
    }

    #[test]
    fn logs_the_platforms_answer_only_when_it_changes() {
        assert!(state_changed("", "NOT_CHOSEN"));
        assert!(state_changed("NOT_CHOSEN", "READY"));
        assert!(!state_changed("READY", "ready"));
    }

    #[test]
    fn reports_the_download_then_the_install_as_the_platform_reads_them() {
        // BackupInstallResultRequest: state DOWNLOADING with progress (%), then INSTALLING.
        assert_eq!(downloading(40), json!({ "state": "DOWNLOADING", "progress": 40 }));
        assert_eq!(installing(), json!({ "state": "INSTALLING" }));
        assert!(installing().get("progress").is_none());
    }

    #[test]
    fn logs_a_failed_poll_by_its_status_only() {
        assert_eq!(
            failure_summary("GET /assistant/backup/install?os=windows&arch=x86_64 failed (401 Unauthorized)"),
            "HTTP 401"
        );
        assert_eq!(failure_summary("GET /x failed (503 Service Unavailable)"), "HTTP 503");
        // A transport or parse error: its text (URL, host) is never kept.
        assert_eq!(
            failure_summary("error sending request for url (https://api-dev.workedin.ca/api/v1/x?os=windows)"),
            "no usable answer"
        );
        assert_eq!(failure_summary("missing field `state` at line 1 column 2"), "no usable answer");
        assert_eq!(failure_summary("GET /x failed (ab"), "no usable answer");
        assert_eq!(failure_summary(""), "no usable answer");
    }

    #[test]
    fn the_installer_logs_into_the_folder_given() {
        let dir = std::path::Path::new(r"C:\Windows\SystemTemp\wi-sec-1\logs");
        assert_eq!(log_dir_arg(dir), r"--log-dir=C:\Windows\SystemTemp\wi-sec-1\logs");
        assert!(installed(&InstallerExit::Installed) && installed(&InstallerExit::RebootNeeded));
        assert!(!installed(&InstallerExit::Busy) && !installed(&InstallerExit::Failed(String::new())));
    }

    #[test]
    fn maps_installer_exit_codes() {
        assert_eq!(installer_exit(0), InstallerExit::Installed);
        assert_eq!(installer_exit(3010), InstallerExit::RebootNeeded);
        assert_eq!(installer_exit(1618), InstallerExit::Busy);
        assert!(matches!(installer_exit(1603), InstallerExit::Failed(r) if r.contains("1603")));
    }

    #[test]
    fn reads_a_uuid_agent_id_only() {
        assert_eq!(
            parse_agent_id("{ab12cd34-0000-4000-8000-000000000001}").as_deref(),
            Some("AB12CD34-0000-4000-8000-000000000001")
        );
        assert_eq!(parse_agent_id(" 2026-11-23 "), None);
        assert_eq!(parse_agent_id(""), None);
    }

    #[test]
    fn downloads_and_registers_only_with_acronis() {
        let path = agent_signature::ACRONIS_INSTALLER_PATH;
        let hosts = agent_signature::ACRONIS_HOSTS;
        assert!(agent_signature::package_url_allowed(
            "https://ca02-cloud.acronis.com/download/u/baas/4.0/26.11.43564/AcronisCyberProtect_AgentForWindows_web.exe",
            hosts,
            path
        ));
        assert!(!agent_signature::package_url_allowed("https://evil.example/download/u/baas/x.exe", hosts, path));
        assert!(!agent_signature::package_url_allowed("https://ca02-cloud.acronis.com/bc/api/x", hosts, path));
        assert!(server_allowed("https://ca02-cloud.acronis.com"));
        assert!(server_allowed("https://ca02-cloud.acronis.com/"));
        assert!(!server_allowed("http://ca02-cloud.acronis.com"));
        assert!(!server_allowed("https://ca02-cloud.acronis.com.evil.example"));
        assert!(!server_allowed("https://ca02-cloud.acronis.com/elsewhere"));
    }

    #[test]
    fn removes_only_acronis_windows_installer_products() {
        let entries = vec![
            ("{11111111-2222-3333-4444-555555555555}".to_string(), "Acronis".to_string(), true),
            ("{66666666-2222-3333-4444-555555555555}".to_string(), "SentinelOne".to_string(), true),
            ("AcronisAgent".to_string(), "Acronis".to_string(), false),
            ("{77777777-2222-3333-4444-555555555555}".to_string(), "Acronis International GmbH".to_string(), false),
        ];
        assert_eq!(acronis_products(&entries), vec!["{11111111-2222-3333-4444-555555555555}".to_string()]);
        let lower = vec![("{abcdef12-2222-3333-4444-555555555555}".to_string(), "Acronis".to_string(), true)];
        assert_eq!(acronis_products(&lower), vec!["{ABCDEF12-2222-3333-4444-555555555555}".to_string()]);
    }
}
