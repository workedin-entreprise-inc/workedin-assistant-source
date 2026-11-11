// User-account finding rules. Facts in → finding out; no OS access.

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::facts::{AccountInfo, Tri};
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(GuestEnabled));
    v.push(Box::new(AutoLogonEnabled));
    v.push(Box::new(NoAccountLockout));
    v.push(Box::new(WeakMinPasswordLength));
    v.push(Box::new(PasswordNeverExpires));
}

/// ACC-005 — one or more enabled local accounts have a password set to never
/// expire. Objective inventory; the expert judges acceptability.
pub struct PasswordNeverExpires;
impl FindingRule for PasswordNeverExpires {
    fn code(&self) -> &'static str { "ACC-005" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let users = &a.accounts.as_ref()?.local_users;
        let flagged: Vec<&AccountInfo> = users
            .iter()
            .filter(|u| u.enabled && u.password_never_expires)
            .collect();
        if flagged.is_empty() {
            return None;
        }
        let mut finding = Finding::new(
            self.code(), self.version(), Category::Accounts, Severity::Low,
            "Passwords set to never expire",
            format!(
                "{} enabled local account(s) have a password configured to never expire.",
                flagged.len()
            ),
        )
        .with_param("count", flagged.len());
        for u in flagged {
            let admin = if u.is_admin { " (administrator)" } else { "" };
            finding = finding.with_evidence(format!("{}{admin}", u.name));
        }
        Some(finding)
    }
}

/// Minimum acceptable password length before flagging.
const MIN_PASSWORD_LENGTH: u32 = 8;

/// ACC-003 — no account lockout policy (threshold = 0).
pub struct NoAccountLockout;
impl FindingRule for NoAccountLockout {
    fn code(&self) -> &'static str { "ACC-003" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        if a.accounts.as_ref()?.lockout_threshold? == 0 {
            Some(Finding::new(
                self.code(), self.version(), Category::Accounts, Severity::Medium,
                "No account lockout policy",
                "Accounts are never locked out after repeated failed sign-in attempts.".to_string(),
            ))
        } else {
            None
        }
    }
}

/// ACC-004 — the minimum password length is weak.
pub struct WeakMinPasswordLength;
impl FindingRule for WeakMinPasswordLength {
    fn code(&self) -> &'static str { "ACC-004" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let len = a.accounts.as_ref()?.min_password_length?;
        if len >= MIN_PASSWORD_LENGTH {
            return None;
        }
        Some(Finding::new(
            self.code(), self.version(), Category::Accounts, Severity::Medium,
            "Weak minimum password length",
            format!("The local policy allows passwords as short as {len} characters."),
        )
        .with_param("length", len))
    }
}

/// ACC-001 — the built-in Guest account is enabled.
pub struct GuestEnabled;
impl FindingRule for GuestEnabled {
    fn code(&self) -> &'static str { "ACC-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        match a.accounts.as_ref()?.guest_enabled {
            Tri::On => Some(
                Finding::new(
                    self.code(), self.version(), Category::Accounts, Severity::High,
                    "The Guest account is enabled",
                    "The built-in Guest account is active and can be used to sign in.".to_string(),
                ),
            ),
            _ => None,
        }
    }
}

/// ACC-002 — automatic logon is configured.
pub struct AutoLogonEnabled;
impl FindingRule for AutoLogonEnabled {
    fn code(&self) -> &'static str { "ACC-002" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        match a.accounts.as_ref()?.auto_logon {
            Tri::On => Some(
                Finding::new(
                    self.code(), self.version(), Category::Accounts, Severity::High,
                    "Automatic logon is enabled",
                    "Windows is configured to sign in a user automatically at boot, bypassing the lock screen.".to_string(),
                ),
            ),
            _ => None,
        }
    }
}
