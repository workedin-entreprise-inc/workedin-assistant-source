// User Accounts collector — local users (enabled, admin, password-never-expires),
// guest-account state (by SID, so localized names work — WP-63), and auto-logon.
// Local users + admin membership come from a single PowerShell/JSON call (no
// per-account spawns); auto-logon is a registry read. The JSON→facts mapping is
// pure and unit-tested. Facts only.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;
use crate::assessment::facts::{AccountInfo, Tri, UserAccountsInformation};

pub struct AccountsCollector;

#[async_trait]
impl Collector for AccountsCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::Accounts,
            name: "User Accounts",
            category: Category::Accounts,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 400,
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| {
                CollectorOutput::Failed(CollectorError::unexpected("accounts collector task panicked"))
            })
    }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::platform::win;

    // AutoAdminLogon "1" with a stored DefaultPassword = silent logon at boot.
    let auto_logon = auto_logon_from(
        win::reg_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoAdminLogon")
            .as_deref(),
    );

    // Local users + Administrators membership in one JSON document.
    // The SID identifies the built-in guest account (…-501) whatever its localized
    // name ("Guest", "Invité"…). WP-63.
    let script = "$u = Get-LocalUser | Select-Object Name,Enabled,\
        @{n='PwNeverExpires';e={ $null -eq $_.PasswordExpires }},@{n='Sid';e={ $_.SID.Value }}; \
        $a = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | \
        ForEach-Object { $_.Name }); \
        @{ users = @($u); admins = $a } | ConvertTo-Json -Depth 4 -Compress";

    match win::run(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", script],
    ) {
        Some(json) => match build_accounts(&json, auto_logon) {
            Some(mut info) => {
                // Local password policy from `net accounts` (best-effort; English labels).
                if let Some(na) = win::run("net", &["accounts"]) {
                    let (min_len, lockout) = parse_net_accounts(&na);
                    info.min_password_length = min_len;
                    info.lockout_threshold = lockout;
                }
                CollectorOutput::Facts(CollectorFacts::Accounts(info))
            }
            None => CollectorOutput::Failed(CollectorError::parse("could not parse Get-LocalUser output")),
        },
        None => CollectorOutput::Failed(CollectorError::unexpected("powershell could not be run")),
    }
}

/// Parse `net accounts` for (min password length, lockout threshold). "Never" lockout = 0.
/// Pure (no OS access) → unit-testable. English labels only; None when not found.
pub fn parse_net_accounts(out: &str) -> (Option<u32>, Option<u32>) {
    let mut min_len = None;
    let mut lockout = None;
    for line in out.lines() {
        let lower = line.to_lowercase();
        if lower.contains("minimum password length") {
            min_len = last_number(line);
        } else if lower.contains("lockout threshold") {
            lockout = if lower.contains("never") { Some(0) } else { last_number(line) };
        }
    }
    (min_len, lockout)
}

fn last_number(line: &str) -> Option<u32> {
    line.split_whitespace().rev().find_map(|t| t.parse::<u32>().ok())
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Accounts collector is Windows-only in V1".to_owned())
}

/// Build account facts from the collector's JSON document `{users:[{Name,Enabled,
/// PwNeverExpires}], admins:["MACHINE\\name", ...]}`. Pure → unit-testable.
/// `admins` entries are matched on their trailing name component (case-insensitive).
pub fn build_accounts(json: &str, auto_logon: Tri) -> Option<UserAccountsInformation> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;

    let admin_names: std::collections::HashSet<String> = v
        .get("admins")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|n| n.as_str())
                .map(leaf_name)
                .collect()
        })
        .unwrap_or_default();

    let mut local_users = Vec::new();
    let mut guest_enabled = Tri::Unknown;
    if let Some(arr) = v.get("users").and_then(|u| u.as_array()) {
        for u in arr {
            let name = u.get("Name").and_then(|n| n.as_str()).unwrap_or("").to_owned();
            if name.is_empty() {
                continue;
            }
            let enabled = u.get("Enabled").and_then(|e| e.as_bool()).unwrap_or(false);
            let password_never_expires = u
                .get("PwNeverExpires")
                .and_then(|e| e.as_bool())
                .unwrap_or(false);
            let is_admin = admin_names.contains(&name.to_lowercase());

            if is_guest(&name, u.get("Sid").and_then(|s| s.as_str())) {
                guest_enabled = if enabled { Tri::On } else { Tri::Off };
            }
            local_users.push(AccountInfo {
                name,
                enabled,
                is_admin,
                password_never_expires,
            });
        }
    }

    Some(UserAccountsInformation {
        local_users,
        guest_enabled,
        auto_logon,
        // Set by the collector from `net accounts` after this builder runs.
        min_password_length: None,
        lockout_threshold: None,
    })
}

/// Windows only writes AutoAdminLogon when automatic logon is set up, so an absent
/// value means off, not unknown (WP-63). "1" = on; anything else = off.
pub fn auto_logon_from(value: Option<&str>) -> Tri {
    match value.map(str::trim) {
        Some("1") => Tri::On,
        _ => Tri::Off,
    }
}

/// The built-in guest account: its well-known RID 501 (SID ending in "-501"), which
/// holds on every language; the English name is the fallback when no SID is given.
pub fn is_guest(name: &str, sid: Option<&str>) -> bool {
    match sid {
        Some(sid) if !sid.is_empty() => sid.trim().ends_with("-501"),
        _ => name.eq_ignore_ascii_case("Guest"),
    }
}

/// "MACHINE\\alice" / "BUILTIN\\Administrator" / "alice" → lowercase "alice".
fn leaf_name(full: &str) -> String {
    full.rsplit(['\\', '/']).next().unwrap_or(full).to_lowercase()
}
