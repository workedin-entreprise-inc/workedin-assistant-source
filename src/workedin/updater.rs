// Self-update for the Workedin Assistant (WP-83).
//
// RustDesk's own updater (api.rustdesk.com) is disabled for custom clients, so this
// replaces it. The release workflow publishes a small manifest on downloads.workedin.ca
// (`version.json`, see `workedin_update::manifest`).
//
// Automatic (installed Windows builds, in the service's `--server` process): a few
// times a day the service reads the manifest. When this computer is in the rollout of
// a newer version, it downloads that MSI and the running version's MSI (for a
// rollback) and checks both: the SHA-256, an Authenticode signature that is valid and
// ours, and the URL is on our channel. Then it waits until nothing is going on
// (`activity`), lets the tray say "Updating…" for a minute, and hands the install to a
// one-off SYSTEM scheduled task (`workedin_update::script`). That task outlives the
// service it replaces, and puts the previous version back if the new one doesn't come
// up. The progress is kept in `update-state.json` across the restart, reported in the
// heartbeat, and read by the tray for its notices.
//
// Manual (the shell's "Update" button): the same manifest, checks and MSI, run by the
// person's own msiexec.
//
// A build can opt out with WORKEDIN_DISABLE_UPDATER.

use hbb_common::{bail, log, ResultType};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use workedin_update::manifest::{self, Channel, Manifest};
use workedin_update::state::{Notice, UpdateState};
use workedin_update::verify;

/// Update manifest published by release-windows.yml. Overridable at build time
/// (e.g. to point a staging build at a test manifest).
const MANIFEST_URL: &str = match option_env!("WORKEDIN_UPDATE_MANIFEST_URL") {
    Some(u) => u,
    None => "https://downloads.workedin.ca/workedin-assistant/latest/version.json",
};

/// The common name on the code-signing certificate our installers carry (Azure
/// Trusted Signing, release-windows.yml). Overridable at build time.
const SIGNER: &str = match option_env!("WORKEDIN_UPDATE_SIGNER") {
    Some(s) => s,
    None => verify::DEFAULT_SIGNER,
};

/// The pins on that certificate (`verify::SignerPin`), baked in by release-windows.yml
/// from repository variables: Trusted Signing's identity EKU(s) and/or exact
/// thumbprints, comma-separated. A build without either never installs an update.
const SIGNER_EKUS: &str = match option_env!("WORKEDIN_UPDATE_SIGNER_EKUS") {
    Some(s) => s,
    None => "",
};
const SIGNER_THUMBPRINTS: &str = match option_env!("WORKEDIN_UPDATE_SIGNER_THUMBPRINTS") {
    Some(s) => s,
    None => "",
};

fn signer_pin() -> verify::SignerPin {
    verify::SignerPin::new(SIGNER, SIGNER_THUMBPRINTS, SIGNER_EKUS)
}

/// This build's entry in the manifest, `<os>-<arch>`. Windows keeps the legacy
/// `windows-x86_64` (the top-level url/sha256 older Assistants read). macOS and Linux
/// have their own keys, so the Windows MSI is never offered to them (WP-291/WP-292).
#[cfg(windows)]
const PLATFORM: &str = manifest::LEGACY_PLATFORM;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const PLATFORM: &str = "macos-aarch64";
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
const PLATFORM: &str = "macos-x86_64";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const PLATFORM: &str = "linux-x86_64";
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const PLATFORM: &str = "linux-aarch64";
#[cfg(not(any(
    windows,
    all(target_os = "macos", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
)))]
const PLATFORM: &str = "unsupported";

/// Whether this build can apply an update. Only Windows can so far (macOS: WP-256), so
/// elsewhere nothing is offered even if the manifest lists this platform.
const CAN_INSTALL: bool = cfg!(windows);

/// An installer is far smaller; anything bigger isn't ours.
const MAX_INSTALLER_BYTES: u64 = 512 * 1024 * 1024;

/// The shape of `version.json` the shell's button reads.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub version: String,
    pub url: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub notes: String,
}

/// A downloaded installer that failed a check (as opposed to a download that failed).
#[derive(Debug)]
struct Untrusted(String);

/// An installer that couldn't be checked here (PowerShell failed or is locked down, no
/// checksum published): nothing against the installer, so not held against its version.
#[derive(Debug)]
struct Unverified(String);

impl std::fmt::Display for Untrusted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Display for Unverified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Untrusted {}
impl std::error::Error for Unverified {}

/// True when this build opted out of self-update (set on the Store-submitted build).
fn updater_disabled() -> bool {
    option_env!("WORKEDIN_DISABLE_UPDATER")
        .map_or(false, |v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// No redirects: the channel check is on the URL asked for, so a redirect could otherwise
/// fetch from anywhere.
fn http(timeout_secs: u64) -> ResultType<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

fn channel() -> ResultType<Channel> {
    match Channel::of_manifest(MANIFEST_URL) {
        Some(c) => Ok(c),
        None => bail!("the update manifest URL isn't an https URL with a product folder"),
    }
}

fn fetch_manifest() -> ResultType<Manifest> {
    let resp = http(30)?.get(MANIFEST_URL).send()?;
    if !resp.status().is_success() {
        bail!("update manifest fetch failed: {}", resp.status());
    }
    Ok(resp.json()?)
}

/// Download `url` (on our channel) into memory, refusing anything oversized.
#[cfg(windows)]
fn download(url: &str) -> ResultType<Vec<u8>> {
    if !channel()?.allows(url) {
        bail!(Untrusted(format!("{url} isn't on our download channel")));
    }
    let resp = http(600)?.get(url).send()?.error_for_status()?;
    if resp.content_length().map_or(false, |n| n > MAX_INSTALLER_BYTES) {
        bail!(Untrusted(format!("{url} is too large to be our installer")));
    }
    let bytes = resp.bytes()?;
    if bytes.len() as u64 > MAX_INSTALLER_BYTES {
        bail!(Untrusted(format!("{url} is too large to be our installer")));
    }
    Ok(bytes.to_vec())
}

#[cfg(windows)]
fn powershell(command: &str) -> String {
    crate::assessment::platform::win::run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", command],
    )
    .unwrap_or_default()
}

/// Whether `path` carries a valid Authenticode signature from our pinned certificate.
#[cfg(windows)]
fn check_signature(path: &std::path::Path) -> ResultType<()> {
    let pin = signer_pin();
    if !pin.refused.is_empty() {
        log::warn!("update: these signer pins aren't an identity EKU or a thumbprint, so are ignored: {:?}", pin.refused);
    }
    let out = powershell(&verify::authenticode_command(&path.to_string_lossy()));
    match verify::signature(&out, &pin) {
        verify::Signature::Ours => Ok(()),
        verify::Signature::NotOurs(why) => {
            bail!(Untrusted(format!("{} isn't signed by {SIGNER}'s pinned certificate: {why}", path.display())))
        }
        verify::Signature::Unknown(why) => {
            bail!(Unverified(format!("couldn't check the signature of {}: {why}", path.display())))
        }
    }
}

/// The version the MSI at `path` installs, read from the MSI itself.
#[cfg(windows)]
fn msi_version(path: &std::path::Path) -> Option<String> {
    verify::msi_version(&powershell(&verify::msi_version_command(&path.to_string_lossy())))
}

/// Checks an installer, already checksummed, before it's trusted: our signature, and
/// that the MSI itself installs `expected` (the manifest's word isn't enough: a replayed
/// or edited manifest could otherwise point at a genuine older build). Fails with
/// `Untrusted` when it isn't, `Unverified` when that couldn't be checked.
#[cfg(windows)]
fn check_installer(path: &std::path::Path, expected: &str) -> ResultType<()> {
    let name = path.display();
    check_signature(path)?;
    match msi_version(path) {
        Some(v) if workedin_update::version::same(&v, expected) => Ok(()),
        Some(v) => bail!(Untrusted(format!("{name} installs {v}, not {expected}"))),
        None => bail!(Unverified(format!("can't read which version {name} installs"))),
    }
}

// ----- The shell's "Update" button ------------------------------------------------

/// Fetch the manifest and return it only if it advertises a newer version than the
/// running build. Returns None when disabled, offline, or already up to date.
pub fn check() -> ResultType<Option<UpdateInfo>> {
    if updater_disabled() || !CAN_INSTALL {
        return Ok(None);
    }
    let m = fetch_manifest()?;
    // The button is the person's choice, so the rollout share doesn't apply; the
    // download's checks do (download_and_install).
    let artifact = match m.artifact_for(PLATFORM) {
        Some(a) if workedin_update::version::is_newer(&m.version, crate::VERSION) => a,
        _ => return Ok(None),
    };
    Ok(Some(UpdateInfo {
        version: m.version,
        url: artifact.url,
        sha256: artifact.sha256,
        notes: m.notes,
    }))
}

/// Download the MSI for `info`, check it, and launch the in-place installer. This runs in
/// the window's process, which only sees its own work (its scans, the sessions it
/// opened): it refuses while those run. Connections the service hosts aren't visible
/// here, so this doesn't wait for a support session someone has open on this computer:
/// the person at it asked for the update.
#[cfg(windows)]
pub fn download_and_install(info: &UpdateInfo) -> ResultType<()> {
    if updater_disabled() {
        bail!("updater disabled for this build");
    }
    if !workedin_update::version::is_newer(&info.version, crate::VERSION) {
        bail!("{} isn't newer than this version", info.version);
    }
    if !super::activity::snapshot().is_idle(super::activity::now()) {
        bail!("a remote session, scan or install is running; update deferred");
    }
    let bytes = download(&info.url)?;
    if !verify::sha256_matches(&bytes, &info.sha256) {
        bail!("downloaded installer failed its integrity check");
    }
    let name = verify::file_name(&info.url).unwrap_or("workedin-assistant-update.msi");
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, &bytes)?;
    // check_installer also makes sure the MSI itself is the newer version.
    if let Err(e) = check_installer(&path, &info.version) {
        std::fs::remove_file(&path).ok();
        return Err(e);
    }
    let p = path.to_string_lossy().to_string();
    log::info!("installing update {} from {}", info.version, p);
    // Signed MSI + deterministic UpgradeCode → in-place upgrade. `true` = kill the
    // running app so the installer can replace it.
    crate::platform::update_me_msi(p.as_str(), true)?;
    Ok(())
}

#[cfg(not(windows))]
pub fn download_and_install(_info: &UpdateInfo) -> ResultType<()> {
    bail!("auto-update is Windows-only");
}

// ----- State shared with the heartbeat and the tray --------------------------------

/// The folder that holds the downloads, the state and the watchdog: a folder of its own
/// in Program Files, where only administrators can create anything, so nobody can make
/// it beforehand with access of their own (as they could in ProgramData) and swap what
/// SYSTEM installs. Every person's tray can read the state there.
fn dir() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramFiles")?;
        return Some(std::path::PathBuf::from(base).join(format!("{} Updates", crate::get_app_name())));
    }
    #[cfg(not(windows))]
    None
}

const STATE_FILE: &str = "update-state.json";

fn load_state() -> UpdateState {
    dir()
        .and_then(|d| std::fs::read_to_string(d.join(STATE_FILE)).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// What the heartbeat reports as `updateState`/`updateVersion`. None where this build
/// can't update itself (not installed, or not Windows); `UPDATES_ELSEWHERE` for a build
/// that opted out because it's updated another way (the Store's).
pub fn heartbeat_fields() -> Option<(&'static str, Option<String>)> {
    if dir().is_none() || !crate::platform::is_installed() {
        return None;
    }
    if updater_disabled() {
        return Some(("UPDATES_ELSEWHERE", None));
    }
    let s = load_state();
    let (phase, version) = s.report();
    Some((phase, version.map(str::to_owned)))
}

/// A notice the tray should show now, with the key that marks it shown.
pub fn pending_notice() -> Option<(Notice, String)> {
    let s = load_state();
    let notice = s.notice(crate::VERSION)?;
    let key = s.notice_key(&notice);
    Some((notice, key))
}

// ----- The automatic updater (service) --------------------------------------------

#[cfg(windows)]
mod auto {
    use super::*;
    use std::path::{Path, PathBuf};
    use workedin_update::manifest::{Offer, Update};
    use workedin_update::script::{self, Watchdog};
    use workedin_update::state::{InstallResult, Phase};

    /// First check after start, then every `CHECK_EVERY_SECS` plus up to an hour, so the
    /// fleet doesn't all ask at once.
    const FIRST_CHECK_SECS: u64 = 120;
    const CHECK_EVERY_SECS: u64 = 6 * 3600;
    const CHECK_JITTER_SECS: u64 = 3600;
    /// After a download that failed (offline, server error), try again sooner.
    const RETRY_SECS: u64 = 1800;
    /// How often a waiting update looks again whether the computer is idle.
    const TICK_SECS: u64 = 60;
    /// How long the "Updating…" notice shows before the install starts.
    const NOTICE_SECS: u64 = 60;
    /// The new version has this long to come up before it's rolled back.
    const HEALTHY_WITHIN_SECS: u64 = 300;
    /// This process says it's up once it has run this long.
    const HEALTHY_AFTER_SECS: u64 = 20;
    const TASK_NAME: &str = "Workedin Assistant update";
    const SCRIPT_FILE: &str = "apply-update.ps1";

    /// A checked update, ready to install.
    struct Ready {
        update: Update,
        msi: PathBuf,
        previous_msi: PathBuf,
        previous_sha256: String,
    }

    /// What a check found.
    enum Checked {
        Nothing,
        Ready(Ready),
        /// The manifest or the download couldn't be fetched: try again sooner than the
        /// next regular check, keeping an update that's ready meanwhile.
        Retry,
    }

    fn now() -> u64 {
        crate::workedin::activity::now()
    }

    fn save(dir: &Path, s: &UpdateState) {
        let tmp = dir.join(format!("{STATE_FILE}.tmp"));
        let ok = serde_json::to_vec_pretty(s)
            .ok()
            .and_then(|b| std::fs::write(&tmp, b).ok())
            .and_then(|_| std::fs::rename(&tmp, dir.join(STATE_FILE)).ok());
        if ok.is_none() {
            log::warn!("update: couldn't save the update state");
        }
    }

    /// Create the folder and give it an ACL of its own: SYSTEM and administrators write,
    /// users only read (what Program Files gives it anyway, without depending on it).
    fn prepare(dir: &Path) -> ResultType<()> {
        std::fs::create_dir_all(dir)?;
        let d = dir.to_string_lossy().to_string();
        let out = std::process::Command::new("icacls")
            .args([d.as_str(), "/inheritance:r"])
            .args(["/grant:r", "*S-1-5-18:(OI)(CI)F"]) // SYSTEM
            .args(["/grant:r", "*S-1-5-32-544:(OI)(CI)F"]) // Administrators
            .args(["/grant:r", "*S-1-5-32-545:(OI)(CI)RX"]) // Users
            .args(["/T", "/Q"])
            .output()?;
        if !out.status.success() {
            bail!("icacls failed: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    }

    /// Take in the watchdog's result, if it left one.
    fn reconcile(dir: &Path, s: &mut UpdateState) {
        let path = dir.join(script::RESULT_FILE);
        let Some(result) = std::fs::read_to_string(&path).ok().and_then(|t| InstallResult::parse(&t)) else {
            return;
        };
        log::info!("update: the install reported {result:?}");
        s.apply_result(result, crate::VERSION, now());
        std::fs::remove_file(&path).ok();
        relaunch_tray();
    }

    /// The installer closes every window and tray of the app, and can't start the tray
    /// for the person itself (it runs as SYSTEM): this service, back in the person's
    /// session, does. `--at-sign-in` keeps the person's "don't open at sign-in" choice.
    fn relaunch_tray() {
        let exe = format!("{}.exe", crate::get_app_name());
        if crate::platform::get_pids_of_process_with_first_arg(&exe, "--tray").is_empty() {
            if let Err(e) = crate::platform::run_as_user(vec!["--tray", "--at-sign-in"]) {
                log::warn!("update: couldn't start the tray again: {e}");
            }
        }
    }

    /// Download `url` to `dir` (reusing a copy that still matches) and check it is our
    /// installer of `version`.
    fn fetch_checked(dir: &Path, url: &str, sha256: &str, version: &str) -> ResultType<PathBuf> {
        let Some(name) = verify::file_name(url) else {
            bail!(Untrusted(format!("{url} has no file name")));
        };
        let path = dir.join(name);
        let cached = std::fs::read(&path).ok().filter(|b| verify::sha256_matches(b, sha256));
        if cached.is_none() {
            std::fs::remove_file(&path).ok();
            let bytes = download(url)?;
            if !verify::sha256_matches(&bytes, sha256) {
                bail!(Untrusted(format!("{name} doesn't match its SHA-256")));
            }
            std::fs::write(&path, &bytes)?;
        }
        if let Err(e) = check_installer(&path, version) {
            if e.downcast_ref::<Untrusted>().is_some() {
                std::fs::remove_file(&path).ok();
            }
            return Err(e);
        }
        Ok(path)
    }

    /// The running version's installer, for a rollback: same release layout, and the
    /// same checks as the new one. Its checksum is the one recorded when the updater
    /// installed this version; for a version installed by hand, its release's
    /// SHA256SUMS.txt.
    fn fetch_previous(dir: &Path, s: &UpdateState, u: &Update) -> ResultType<(PathBuf, String)> {
        let Some(url) = verify::previous_url(&u.url, &u.version, crate::VERSION) else {
            bail!(Untrusted(format!("can't tell where the {} installer is", crate::VERSION)));
        };
        let sha = match s.installed_sha256(crate::VERSION) {
            Some(sha) => sha.to_string(),
            None => {
                let (Some(sums_url), Some(name)) = (verify::sums_url(&url), verify::file_name(&url)) else {
                    bail!(Untrusted(format!("can't tell where the {} checksums are", crate::VERSION)));
                };
                let sums = String::from_utf8_lossy(&download(&sums_url)?).to_string();
                let Some(sha) = verify::sum_for(&sums, name) else {
                    bail!(Unverified(format!("{sums_url} has no checksum for {name}")));
                };
                sha
            }
        };
        Ok((fetch_checked(dir, &url, &sha, crate::VERSION)?, sha))
    }

    /// Remove installers other than these.
    fn tidy(dir: &Path, keep: &[&Path]) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for e in entries.flatten() {
            let p = e.path();
            let is_msi = p.extension().map_or(false, |x| x.eq_ignore_ascii_case("msi"));
            if is_msi && !keep.iter().any(|k| *k == p.as_path()) {
                std::fs::remove_file(&p).ok();
            }
        }
    }

    /// Read the manifest and, for an update this computer should take, download and
    /// check it.
    fn check(dir: &Path, s: &mut UpdateState) -> Checked {
        let manifest = match fetch_manifest() {
            Ok(m) => m,
            Err(e) => {
                log::debug!("update: no manifest: {e}");
                return Checked::Retry;
            }
        };
        let Ok(channel) = channel() else { return Checked::Nothing };
        let offer = manifest::decide(
            &manifest,
            crate::VERSION,
            PLATFORM,
            &crate::workedin::device_uid(),
            &channel,
            &s.failed_versions,
        );
        let u = match offer {
            Ok(Offer::Update(u)) => u,
            Ok(Offer::UpToDate) => {
                s.up_to_date(now());
                return Checked::Nothing;
            }
            Ok(Offer::Paused) | Ok(Offer::NotYet { .. }) => {
                // A paused rollout also stops an install that was waiting.
                if matches!(s.phase, Phase::Downloading | Phase::WaitingForIdle) {
                    s.up_to_date(now());
                }
                return Checked::Nothing;
            }
            // A version that was rolled back here: keep reporting it until the next one.
            Ok(Offer::Skipped) => return Checked::Nothing,
            Err(why) => {
                log::warn!("update: manifest refused: {why}");
                return Checked::Nothing;
            }
        };
        s.set(Phase::Downloading, &u.version, now());
        save(dir, s);
        let ready = fetch_checked(dir, &u.url, &u.sha256, &u.version).and_then(|msi| {
            let (previous_msi, previous_sha256) = fetch_previous(dir, s, &u)?;
            Ok(Ready { update: u.clone(), msi, previous_msi, previous_sha256 })
        });
        match ready {
            Ok(r) => {
                tidy(dir, &[&r.msi, &r.previous_msi]);
                s.set(Phase::WaitingForIdle, &u.version, now());
                Checked::Ready(r)
            }
            Err(e) if e.downcast_ref::<Untrusted>().is_some() => {
                log::warn!("update: {} refused: {e}", u.version);
                s.failed(&u.version, e.to_string(), now());
                Checked::Nothing
            }
            Err(e) if e.downcast_ref::<Unverified>().is_some() => {
                log::warn!("update: {} couldn't be checked, retrying later: {e}", u.version);
                s.unverified(&u.version, e.to_string(), now());
                Checked::Retry
            }
            Err(e) => {
                log::info!("update: {} download failed, retrying later: {e}", u.version);
                Checked::Retry
            }
        }
    }

    /// Install `r` if the computer is idle: the notice first, then the watchdog task.
    /// Returns true once `r` is done with (handed over, or failed).
    fn try_install(dir: &Path, s: &mut UpdateState, r: &Ready) -> bool {
        let busy = crate::workedin::activity::snapshot().busy(now());
        if !busy.is_empty() {
            let why: Vec<&str> = busy.iter().map(|b| b.as_str()).collect();
            log::debug!("update: {} waits for {}", r.update.version, why.join(", "));
            return false;
        }
        s.installing(&r.update.version, crate::VERSION, now());
        s.installing_sha256 = Some(r.update.sha256.clone());
        save(dir, s);
        std::thread::sleep(Duration::from_secs(NOTICE_SECS));
        if !crate::workedin::activity::snapshot().is_idle(now()) {
            s.set(Phase::WaitingForIdle, &r.update.version, now());
            return false;
        }
        match launch_watchdog(dir, r) {
            Ok(()) => {
                log::info!("update: installing {} (from {})", r.update.version, crate::VERSION);
                true
            }
            Err(e) => {
                log::warn!("update: couldn't start the install of {}: {e}", r.update.version);
                if e.downcast_ref::<Unverified>().is_some() {
                    s.unverified(&r.update.version, e.to_string(), now());
                } else {
                    s.failed(&r.update.version, e.to_string(), now());
                }
                true
            }
        }
    }

    fn launch_watchdog(dir: &Path, r: &Ready) -> ResultType<()> {
        // Checked again: they sat on disk between the download and now. The new one must
        // still be newer than what runs: never a downgrade, whatever the manifest said.
        if !workedin_update::version::is_newer(&r.update.version, crate::VERSION) {
            bail!("{} isn't newer than {}", r.update.version, crate::VERSION);
        }
        for (p, sha, version) in [
            (&r.msi, &r.update.sha256, r.update.version.as_str()),
            (&r.previous_msi, &r.previous_sha256, crate::VERSION),
        ] {
            if !verify::sha256_matches(&std::fs::read(p)?, sha) {
                bail!("{} changed since it was downloaded", p.display());
            }
            check_installer(p, version)?;
        }
        let (d, msi, prev) = (
            dir.to_string_lossy().to_string(),
            r.msi.to_string_lossy().to_string(),
            r.previous_msi.to_string_lossy().to_string(),
        );
        let app = crate::get_app_name();
        let text = Watchdog {
            dir: &d,
            new_msi: &msi,
            new_version: &r.update.version,
            previous_msi: &prev,
            previous_version: crate::VERSION,
            service: &app,
            task_name: TASK_NAME,
            healthy_within_secs: HEALTHY_WITHIN_SECS,
        }
        .render()
        .map_err(|e| hbb_common::anyhow::anyhow!(e))?;
        let script_path = dir.join(SCRIPT_FILE);
        std::fs::write(&script_path, text)?;

        let run = format!(
            "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\"",
            script_path.display()
        );
        // A task, not a child process: the installer stops this service and its children.
        let create = std::process::Command::new("schtasks")
            .args(["/Create", "/TN", TASK_NAME, "/TR", &run, "/SC", "ONCE", "/ST", "00:00"])
            .args(["/RU", "SYSTEM", "/RL", "HIGHEST", "/F"])
            .output()?;
        if !create.status.success() {
            bail!("schtasks /Create failed: {}", String::from_utf8_lossy(&create.stderr).trim());
        }
        let start = std::process::Command::new("schtasks").args(["/Run", "/TN", TASK_NAME]).output()?;
        if !start.status.success() {
            bail!("schtasks /Run failed: {}", String::from_utf8_lossy(&start.stderr).trim());
        }
        Ok(())
    }

    /// When Windows last started, ms since the epoch.
    fn booted_at() -> u64 {
        let up = unsafe { winapi::um::sysinfoapi::GetTickCount64() };
        now().saturating_sub(up)
    }

    /// Fixed per computer, so not every Assistant checks at the same minute.
    fn jitter_secs() -> u64 {
        let digest = verify::sha256_hex(crate::workedin::device_uid().as_bytes());
        u64::from_str_radix(&digest[..8], 16).unwrap_or(0) % CHECK_JITTER_SECS
    }

    pub fn run() {
        let Some(dir) = dir() else { return };
        if let Err(e) = prepare(&dir) {
            log::warn!("update: can't prepare {}: {e}", dir.display());
            return;
        }
        let mut s = load_state();
        s.started(crate::VERSION);
        reconcile(&dir, &mut s);
        s.check_restart(crate::VERSION, booted_at(), now());
        save(&dir, &s);

        // Tell an install watchdog waiting on us that this version is up.
        std::thread::sleep(Duration::from_secs(HEALTHY_AFTER_SECS));
        std::fs::write(dir.join(script::HEALTHY_FILE), crate::VERSION).ok();

        let mut next_check = now() + FIRST_CHECK_SECS * 1000;
        let mut ready: Option<Ready> = None;
        loop {
            let before = s.clone();
            reconcile(&dir, &mut s);
            s.check_install_timeout(now());
            // Nothing new while an install is under way or waits for Windows to restart.
            if !matches!(s.phase, Phase::Installing | Phase::RestartPending) {
                if now() >= next_check {
                    next_check = now() + (CHECK_EVERY_SECS + jitter_secs()) * 1000;
                    match check(&dir, &mut s) {
                        Checked::Ready(r) => ready = Some(r),
                        Checked::Nothing => ready = None,
                        Checked::Retry => next_check = now() + RETRY_SECS * 1000,
                    }
                }
                if let Some(r) = &ready {
                    if try_install(&dir, &mut s, r) {
                        ready = None;
                    }
                }
            }
            if s != before {
                save(&dir, &s);
            }
            std::thread::sleep(Duration::from_secs(TICK_SECS));
        }
    }
}

/// Start the automatic updater, once, in the service's `--server` process of an
/// installed build.
pub fn start() {
    #[cfg(windows)]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        if updater_disabled() || !crate::is_server() || !crate::platform::is_installed() {
            return;
        }
        ONCE.call_once(|| {
            std::thread::spawn(auto::run);
        });
    }
}
