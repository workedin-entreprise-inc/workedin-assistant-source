//! The update's progress. The service keeps it in `update-state.json` next to the
//! downloads, because the install restarts the service (and may roll it back): the
//! version that comes up next reads where things stand. The tray reads it too, to tell
//! the person at the computer.

use serde::{Deserialize, Serialize};

/// How often one version may fail to install before it's left for the next one.
pub const MAX_ATTEMPTS: u32 = 3;
/// An install with no result after this long is taken as failed.
pub const INSTALL_TIMEOUT_MS: u64 = 30 * 60 * 1000;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Phase {
    #[default]
    UpToDate,
    Downloading,
    WaitingForIdle,
    Installing,
    /// Installed, but Windows needs a restart before the new version runs.
    RestartPending,
    RolledBack,
    Failed,
}

impl Phase {
    /// The value the heartbeat reports (`updateState`).
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::UpToDate => "UP_TO_DATE",
            Phase::Downloading => "DOWNLOADING",
            Phase::WaitingForIdle => "WAITING_FOR_IDLE",
            Phase::Installing => "INSTALLING",
            Phase::RestartPending => "RESTART_PENDING",
            Phase::RolledBack => "ROLLED_BACK",
            Phase::Failed => "FAILED",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpdateState {
    pub phase: Phase,
    /// The version the phase is about (the one being installed, or that failed).
    pub version: Option<String>,
    /// The version that was running when the install started (what a rollback restores).
    pub from_version: Option<String>,
    /// When the phase started, ms since the epoch.
    pub at_ms: u64,
    /// Why, in plain words (failures only).
    pub detail: String,
    /// Failed installs of `version` so far.
    pub attempts: u32,
    /// Versions that were rolled back or kept failing here: not offered again while the
    /// same version runs (`started`).
    pub failed_versions: Vec<String>,
    /// The version that ran last time the service started.
    pub running: Option<String>,
    /// Set when the version now running was installed by the updater, for the tray's
    /// "Updated to …" notice.
    pub updated_to: Option<String>,
    /// The SHA-256 of the MSI being installed (`version`), kept until it's known to be up.
    pub installing_sha256: Option<String>,
    /// The MSI the updater installed the running version from: a rollback to that version
    /// must be that exact file.
    pub installed: Option<InstalledMsi>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct InstalledMsi {
    pub version: String,
    pub sha256: String,
}

/// What the watchdog script writes when it's done (`update-result.txt`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallResult {
    /// The new version came up.
    Installed(String),
    /// The installer itself failed (Windows Installer undid it): the old version stayed.
    Failed { version: String, exit_code: i64 },
    /// The new version was installed but didn't come up, so the old one was put back.
    RolledBack(String),
    /// The new version didn't come up, and putting the old one back failed too.
    RollbackFailed { version: String, exit_code: i64 },
    /// Installed, but it only runs after a restart (msiexec 3010 or 1641).
    RestartPending(String),
}

impl InstallResult {
    pub fn parse(text: &str) -> Option<InstallResult> {
        let mut parts = text.split_whitespace();
        let kind = parts.next()?;
        let version = parts.next()?.to_string();
        let exit_code = parts.next().and_then(|c| c.parse().ok()).unwrap_or(-1);
        match kind {
            "installed" => Some(InstallResult::Installed(version)),
            "rolled-back" => Some(InstallResult::RolledBack(version)),
            "failed" => Some(InstallResult::Failed { version, exit_code }),
            "rollback-failed" => Some(InstallResult::RollbackFailed { version, exit_code }),
            "restart-pending" => Some(InstallResult::RestartPending(version)),
            _ => None,
        }
    }
}

/// A notice for the person at the computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    Updating,
    Updated(String),
}

impl UpdateState {
    fn enter(&mut self, phase: Phase, version: Option<String>, now_ms: u64) {
        if self.version != version {
            self.attempts = 0;
        }
        self.phase = phase;
        self.version = version;
        self.at_ms = now_ms;
        self.detail.clear();
    }

    pub fn set(&mut self, phase: Phase, version: &str, now_ms: u64) {
        self.enter(phase, Some(version.to_string()), now_ms);
    }

    pub fn up_to_date(&mut self, now_ms: u64) {
        let updated_to = self.updated_to.take();
        self.enter(Phase::UpToDate, None, now_ms);
        self.updated_to = updated_to;
    }

    /// Start an install of `version` from `running`.
    pub fn installing(&mut self, version: &str, running: &str, now_ms: u64) {
        self.set(Phase::Installing, version, now_ms);
        self.from_version = Some(running.to_string());
        self.updated_to = None;
        self.installing_sha256 = None;
    }

    /// The SHA-256 of the MSI installing `version` was first seen with, if the updater
    /// installed it here.
    pub fn installed_sha256(&self, version: &str) -> Option<&str> {
        self.installed
            .as_ref()
            .filter(|i| i.version == version && !i.sha256.is_empty())
            .map(|i| i.sha256.as_str())
    }

    fn give_up_on(&mut self, version: &str) {
        if !self.failed_versions.iter().any(|v| v == version) {
            self.failed_versions.push(version.to_string());
        }
    }

    /// The service started with `running`. When that isn't the version that ran before
    /// (an update, or one installed by hand), earlier failures don't hold any more.
    pub fn started(&mut self, running: &str) {
        if self.running.as_deref().map_or(false, |r| r != running) {
            self.failed_versions.clear();
        }
        self.running = Some(running.to_string());
    }

    /// `version` couldn't be checked here (PowerShell failed, no checksum published):
    /// that says nothing against it, so it's tried again later without counting as a
    /// failed attempt.
    pub fn unverified(&mut self, version: &str, detail: String, now_ms: u64) {
        let attempts = if self.version.as_deref() == Some(version) { self.attempts } else { 0 };
        self.set(Phase::Failed, version, now_ms);
        self.attempts = attempts;
        self.detail = detail;
    }

    /// Record a failed install: retried up to `MAX_ATTEMPTS`, then that version is left.
    pub fn failed(&mut self, version: &str, detail: String, now_ms: u64) {
        let attempts = if self.version.as_deref() == Some(version) { self.attempts } else { 0 } + 1;
        self.set(Phase::Failed, version, now_ms);
        self.attempts = attempts;
        self.detail = detail;
        if attempts >= MAX_ATTEMPTS {
            self.give_up_on(version);
        }
    }

    /// Take in the watchdog's result. `running` is the version of this process.
    pub fn apply_result(&mut self, result: InstallResult, running: &str, now_ms: u64) {
        match result {
            InstallResult::Installed(v) if crate::version::at_least(running, &v) => {
                if let Some(sha256) = self.installing_sha256.take() {
                    self.installed = Some(InstalledMsi { version: v.clone(), sha256 });
                }
                self.enter(Phase::UpToDate, None, now_ms);
                self.updated_to = Some(v);
                self.attempts = 0;
            }
            // Says installed, but an older version is running: something put it back.
            InstallResult::Installed(v) => {
                self.failed(&v, format!("{v} was installed but {running} is running"), now_ms)
            }
            InstallResult::Failed { version, exit_code } => self.failed(
                &version,
                format!("the installer stopped with code {exit_code}; the previous version stayed"),
                now_ms,
            ),
            InstallResult::RolledBack(v) => {
                self.set(Phase::RolledBack, &v, now_ms);
                self.detail = format!("{v} didn't start, so the previous version was restored");
                self.give_up_on(&v);
            }
            InstallResult::RollbackFailed { version, exit_code } => {
                self.set(Phase::Failed, &version, now_ms);
                self.detail = format!(
                    "{version} didn't start, and restoring the previous version failed with code {exit_code}"
                );
                self.give_up_on(&version);
            }
            // Kept as it is until the restart: the version that comes up then settles it.
            InstallResult::RestartPending(v) => self.set(Phase::RestartPending, &v, now_ms),
        }
    }

    /// Settle an install that waited for a restart, once `running` is up after one
    /// (`booted_at_ms`, when Windows last started). Also an install whose watchdog never
    /// reported (a restart Windows Installer started cut it short) but whose version runs.
    pub fn check_restart(&mut self, running: &str, booted_at_ms: u64, now_ms: u64) {
        if !matches!(self.phase, Phase::Installing | Phase::RestartPending) {
            return;
        }
        let v = self.version.clone().unwrap_or_default();
        if crate::version::at_least(running, &v) {
            self.apply_result(InstallResult::Installed(v), running, now_ms);
        } else if self.phase == Phase::RestartPending && booted_at_ms > self.at_ms {
            self.failed(&v, format!("{v} still wasn't running after the restart"), now_ms);
        }
    }

    /// An install that never reported back is taken as failed.
    pub fn check_install_timeout(&mut self, now_ms: u64) {
        if self.phase == Phase::Installing && now_ms.saturating_sub(self.at_ms) > INSTALL_TIMEOUT_MS {
            let v = self.version.clone().unwrap_or_default();
            self.failed(&v, "the installer didn't finish".to_string(), now_ms);
        }
    }

    /// The heartbeat's `updateState` and `updateVersion`. A failure it will try again
    /// is `RETRYING`; `FAILED` means it gave up on that version.
    pub fn report(&self) -> (&'static str, Option<&str>) {
        let phase = match (self.phase, self.version.as_deref()) {
            (Phase::Failed, Some(v)) if !self.failed_versions.iter().any(|f| f == v) => "RETRYING",
            (p, _) => p.as_str(),
        };
        (phase, self.version.as_deref())
    }

    /// What the tray should tell the person, for the version it runs. Its key (shown
    /// once per user) is `notice_key`.
    pub fn notice(&self, running: &str) -> Option<Notice> {
        match self.phase {
            Phase::Installing => Some(Notice::Updating),
            Phase::UpToDate => match &self.updated_to {
                Some(v) if v == running => Some(Notice::Updated(v.clone())),
                _ => None,
            },
            _ => None,
        }
    }

    /// Identifies a notice so each is shown once.
    pub fn notice_key(&self, notice: &Notice) -> String {
        match notice {
            // Per attempt, not per try: an install put off because the computer got busy
            // again within the notice's minute doesn't tell the person a second time.
            Notice::Updating => {
                format!("updating:{}:{}", self.version.as_deref().unwrap_or(""), self.attempts)
            }
            Notice::Updated(v) => format!("updated:{v}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_watchdogs_result_lines_parse() {
        assert_eq!(InstallResult::parse("installed 1.4.3\r\n"), Some(InstallResult::Installed("1.4.3".into())));
        assert_eq!(InstallResult::parse("rolled-back 1.4.3"), Some(InstallResult::RolledBack("1.4.3".into())));
        assert_eq!(
            InstallResult::parse("failed 1.4.3 1603"),
            Some(InstallResult::Failed { version: "1.4.3".into(), exit_code: 1603 })
        );
        assert_eq!(
            InstallResult::parse("failed 1.4.3"),
            Some(InstallResult::Failed { version: "1.4.3".into(), exit_code: -1 })
        );
        assert_eq!(
            InstallResult::parse("rollback-failed 1.4.3 1603"),
            Some(InstallResult::RollbackFailed { version: "1.4.3".into(), exit_code: 1603 })
        );
        assert_eq!(InstallResult::parse("restart-pending 1.4.3 3010"), Some(InstallResult::RestartPending("1.4.3".into())));
        assert_eq!(InstallResult::parse(""), None);
        assert_eq!(InstallResult::parse("weird 1.4.3"), None);
    }

    #[test]
    fn a_successful_install_says_updated_once_on_the_new_version() {
        let mut s = UpdateState::default();
        s.installing("1.4.3", "1.4.2", 10);
        assert_eq!(s.notice("1.4.2"), Some(Notice::Updating));
        s.apply_result(InstallResult::Installed("1.4.3".into()), "1.4.3", 20);
        assert_eq!(s.phase, Phase::UpToDate);
        assert_eq!(s.report(), ("UP_TO_DATE", None));
        assert_eq!(s.notice("1.4.3"), Some(Notice::Updated("1.4.3".into())));
        // Still there after the next check, so a tray that starts later shows it too.
        s.up_to_date(30);
        assert_eq!(s.notice("1.4.3"), Some(Notice::Updated("1.4.3".into())));
    }

    #[test]
    fn a_rollback_is_reported_and_that_version_never_retried() {
        let mut s = UpdateState::default();
        s.installing("1.4.3", "1.4.2", 10);
        s.apply_result(InstallResult::RolledBack("1.4.3".into()), "1.4.2", 20);
        assert_eq!(s.report(), ("ROLLED_BACK", Some("1.4.3")));
        assert_eq!(s.failed_versions, vec!["1.4.3".to_string()]);
        assert_eq!(s.notice("1.4.2"), None);
    }

    #[test]
    fn a_failing_installer_is_retried_then_left() {
        let mut s = UpdateState::default();
        for attempt in 1..=MAX_ATTEMPTS {
            s.installing("1.4.3", "1.4.2", 10);
            s.apply_result(InstallResult::Failed { version: "1.4.3".into(), exit_code: 1603 }, "1.4.2", 20);
            assert_eq!(s.attempts, attempt);
            if attempt < MAX_ATTEMPTS {
                assert_eq!(s.report(), ("RETRYING", Some("1.4.3")));
            }
        }
        assert_eq!(s.report(), ("FAILED", Some("1.4.3")));
        assert!(s.failed_versions.contains(&"1.4.3".to_string()));
    }

    #[test]
    fn an_install_that_never_reports_back_times_out() {
        let mut s = UpdateState::default();
        s.installing("1.4.3", "1.4.2", 0);
        s.check_install_timeout(INSTALL_TIMEOUT_MS);
        assert_eq!(s.phase, Phase::Installing);
        s.check_install_timeout(INSTALL_TIMEOUT_MS + 1);
        assert_eq!(s.phase, Phase::Failed);
        assert_eq!(s.attempts, 1);
    }

    #[test]
    fn installed_but_an_older_version_running_is_a_failure() {
        let mut s = UpdateState::default();
        s.installing("1.4.3", "1.4.2", 0);
        s.apply_result(InstallResult::Installed("1.4.3".into()), "1.4.2", 5);
        assert_eq!(s.phase, Phase::Failed);
    }

    #[test]
    fn the_state_file_reads_back_and_tolerates_missing_fields() {
        let mut s = UpdateState::default();
        s.installing("1.4.3", "1.4.2", 10);
        let back: UpdateState = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
        let old: UpdateState = serde_json::from_str(r#"{"phase":"WAITING_FOR_IDLE"}"#).unwrap();
        assert_eq!(old.phase, Phase::WaitingForIdle);
    }

    #[test]
    fn notice_keys_differ_per_attempt_and_per_version() {
        let mut s = UpdateState::default();
        s.installing("1.4.3", "1.4.2", 10);
        let a = s.notice_key(&Notice::Updating);
        // Put off because the computer got busy, then tried again: no second notice.
        s.set(Phase::WaitingForIdle, "1.4.3", 50);
        s.installing("1.4.3", "1.4.2", 99);
        assert_eq!(a, s.notice_key(&Notice::Updating));
        // After a failed attempt, the next one is told again.
        s.apply_result(InstallResult::Failed { version: "1.4.3".into(), exit_code: 1603 }, "1.4.2", 100);
        s.installing("1.4.3", "1.4.2", 200);
        assert_ne!(a, s.notice_key(&Notice::Updating));
        assert_eq!(s.notice_key(&Notice::Updated("1.4.3".into())), "updated:1.4.3");
    }

    #[test]
    fn the_installed_msi_is_remembered_for_a_later_rollback() {
        let mut s = UpdateState::default();
        s.installing("1.4.3", "1.4.2", 10);
        s.installing_sha256 = Some("ab".repeat(32));
        s.apply_result(InstallResult::Installed("1.4.3".into()), "1.4.3", 20);
        assert_eq!(s.installed_sha256("1.4.3"), Some("ab".repeat(32).as_str()));
        assert_eq!(s.installed_sha256("1.4.2"), None);
        // A failed install of the next version keeps it.
        s.installing("1.4.4", "1.4.3", 30);
        s.apply_result(InstallResult::Failed { version: "1.4.4".into(), exit_code: 1603 }, "1.4.3", 40);
        assert_eq!(s.installed_sha256("1.4.3"), Some("ab".repeat(32).as_str()));
    }

    #[test]
    fn a_failed_rollback_is_reported_as_failed_and_not_retried() {
        let mut s = UpdateState::default();
        s.installing("1.4.3", "1.4.2", 10);
        s.apply_result(InstallResult::RollbackFailed { version: "1.4.3".into(), exit_code: 1603 }, "1.4.2", 20);
        assert_eq!(s.report(), ("FAILED", Some("1.4.3")));
        assert!(s.detail.contains("1603"));
        assert!(s.failed_versions.contains(&"1.4.3".to_string()));
    }

    #[test]
    fn an_install_waiting_for_a_restart_is_neither_rolled_back_nor_skipped() {
        let mut s = UpdateState::default();
        s.installing("1.4.3", "1.4.2", 10);
        s.installing_sha256 = Some("ab".repeat(32));
        s.apply_result(InstallResult::RestartPending("1.4.3".into()), "1.4.2", 20);
        assert_eq!(s.report(), ("RESTART_PENDING", Some("1.4.3")));
        assert!(s.failed_versions.is_empty());
        // The service restarted, but Windows didn't yet: still waiting.
        s.check_restart("1.4.2", 5, 30);
        assert_eq!(s.phase, Phase::RestartPending);
        // After the restart the new version runs.
        s.check_restart("1.4.3", 25, 40);
        assert_eq!(s.report(), ("UP_TO_DATE", None));
        assert_eq!(s.installed_sha256("1.4.3"), Some("ab".repeat(32).as_str()));
        assert_eq!(s.notice("1.4.3"), Some(Notice::Updated("1.4.3".into())));
    }

    #[test]
    fn a_restart_that_didnt_bring_the_new_version_is_a_failed_attempt() {
        let mut s = UpdateState::default();
        s.installing("1.4.3", "1.4.2", 10);
        s.apply_result(InstallResult::RestartPending("1.4.3".into()), "1.4.2", 20);
        s.check_restart("1.4.2", 25, 30);
        assert_eq!(s.report(), ("RETRYING", Some("1.4.3")));
        assert_eq!(s.attempts, 1);
    }

    #[test]
    fn what_couldnt_be_checked_is_retried_without_counting() {
        let mut s = UpdateState::default();
        for _ in 0..MAX_ATTEMPTS + 2 {
            s.unverified("1.4.3", "PowerShell failed".into(), 10);
        }
        assert_eq!(s.attempts, 0);
        assert!(s.failed_versions.is_empty());
        assert_eq!(s.report(), ("RETRYING", Some("1.4.3")));
    }

    #[test]
    fn failures_are_forgotten_once_another_version_runs() {
        let mut s = UpdateState::default();
        s.started("1.4.2");
        s.installing("1.4.3", "1.4.2", 10);
        s.apply_result(InstallResult::RolledBack("1.4.3".into()), "1.4.2", 20);
        // The rolled back version's restart: the same version runs, 1.4.3 stays skipped.
        s.started("1.4.2");
        assert_eq!(s.failed_versions, vec!["1.4.3".to_string()]);
        // Someone installs another version by hand: it's offered again.
        s.started("1.4.4");
        assert!(s.failed_versions.is_empty());
    }

    #[test]
    fn an_install_cut_short_by_a_restart_counts_once_its_version_runs() {
        let mut s = UpdateState::default();
        s.installing("1.4.3", "1.4.2", 10);
        s.check_restart("1.4.2", 5, 20);
        assert_eq!(s.phase, Phase::Installing);
        s.check_restart("1.4.3", 15, 30);
        assert_eq!(s.report(), ("UP_TO_DATE", None));
        assert_eq!(s.updated_to.as_deref(), Some("1.4.3"));
    }
}
