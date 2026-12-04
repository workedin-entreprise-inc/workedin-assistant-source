// The backup agent installer's logs (WP-578).
//
// Acronis' installer writes everything it was given into its logs, the registration
// token included (`name:'REGISTRATION_TOKEN' value:'…'`), and by default leaves them in
// C:\ProgramData\Acronis\InstallationLogs, where NETWORK SERVICE can read them too. The
// token registers any machine into the company's backup account until the platform
// revokes it (it does once the install is reported over) or it expires.
//
// So the installer writes its logs into a folder of our own, inside the installer's
// staging folder (SYSTEM and administrators only), whose ACL is checked before the
// installer runs. Once the install is over the folder is deleted. When it failed, one
// copy is kept for support next to the Assistant's own logs, with every line that holds
// the token removed. As a fallback, should the installer still write into its default
// folder, the token's lines are replaced in the folders it created there during this
// install; nothing of Acronis' is deleted.
// The token is never logged: only how many lines were removed.

use hbb_common::log;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// The folder (under the Assistant's log folder) holding the last failed install's logs.
const SUPPORT_COPY_DIR: &str = "backup-install-failed";
/// Bigger log files aren't copied for support nor scrubbed in place: Acronis' are far smaller.
const MAX_LOG_BYTES: u64 = 32 * 1024 * 1024;
/// Where the installer writes its logs when not told otherwise.
#[cfg(windows)]
const ACRONIS_DEFAULT_LOGS: &str = r"Acronis\InstallationLogs";
/// What replaces a removed line, so support sees something was there.
const REDACTED: &str = "[line removed by the Workedin Assistant: it held the registration token]";

/// Makes the installer's log folder inside its staging folder and checks that only SYSTEM
/// and administrators can reach it. The installer isn't run without it.
pub(crate) fn prepare(staging_dir: &Path) -> Result<PathBuf, String> {
    let dir = staging_dir.join("logs");
    let ready = (|| -> Result<(), String> {
        std::fs::create_dir(&dir).map_err(|_| "could not create the installer's log folder".to_string())?;
        let sddl = folder_sddl(&dir).ok_or("could not read the installer's log folder's permissions")?;
        if !admins_only(&sddl) {
            log::warn!("workedin backup: the installer's log folder isn't SYSTEM and administrators only: {sddl}");
            return Err("the installer's log folder isn't private".to_string());
        }
        Ok(())
    })();
    match ready {
        Ok(()) => Ok(dir),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            Err(e)
        }
    }
}

/// Log folders an earlier install left behind: the Assistant stopped (a restart, an
/// update) while the installer ran, so `finish` never did. Deleted, not kept: the token
/// isn't known any more to remove its lines. Only ours: `logs` in a staging folder.
pub(crate) fn remove_leftovers() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else { return };
    for entry in entries.flatten() {
        let staging = entry.file_name().to_string_lossy().starts_with(super::install::STAGING_PREFIX);
        let logs = entry.path().join("logs");
        if staging && logs.is_dir() && std::fs::remove_dir_all(&logs).is_ok() {
            log::info!("workedin backup: deleted an earlier install's leftover logs");
        }
    }
}

/// The install is over: the log folder goes. When it failed, a copy without the token's
/// lines is kept for support (replacing the last one). Then the token's lines are removed
/// from anything the installer wrote into its default folder since `started`.
pub(crate) fn finish(log_dir: &Path, token: &str, failed: bool, started: SystemTime) {
    if failed {
        keep_for_support(log_dir, token);
    }
    if std::fs::remove_dir_all(log_dir).is_err() && log_dir.exists() {
        // Left to the system's temp clean-up; its ACL keeps it to SYSTEM and administrators.
        log::warn!("workedin backup: could not delete the installer's log folder");
    }
    scrub_default_logs(token, started);
}

fn keep_for_support(log_dir: &Path, token: &str) {
    let dest = hbb_common::config::Config::log_path().join(SUPPORT_COPY_DIR);
    let _ = std::fs::remove_dir_all(&dest);
    if std::fs::create_dir_all(&dest).is_err() {
        return;
    }
    let mut removed = 0;
    for file in log_files(log_dir) {
        let Some(text) = read_log(&file) else { continue };
        let (clean, n) = redact(&text, token);
        removed += n;
        let name = file.strip_prefix(log_dir).unwrap_or(&file).to_string_lossy().replace(['\\', '/'], "_");
        let _ = std::fs::write(dest.join(name), clean);
    }
    log::info!("workedin backup: kept the failed install's logs for support, {removed} line(s) removed");
}

/// The fallback for an installer that ignores `--log-dir`: in its default folders created
/// during this install, the lines holding the token are replaced; nothing is deleted.
fn scrub_default_logs(token: &str, started: SystemTime) {
    let Some(root) = default_logs_root() else { return };
    let Ok(entries) = std::fs::read_dir(&root) else { return };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        // Created during this install only (not merely written to): an earlier install's folder, and anything
        // else of Acronis', is never touched. Without a creation time, nothing is.
        let recent = entry.metadata().and_then(|m| m.created()).map(|t| t >= started).unwrap_or(false);
        if !path.is_dir() || !recent {
            continue;
        }
        for file in log_files(&path) {
            let Some(text) = read_log(&file) else { continue };
            let (clean, n) = redact(&text, token);
            if n > 0 && std::fs::write(&file, clean).is_ok() {
                removed += n;
            }
        }
    }
    if removed > 0 {
        log::warn!("workedin backup: the installer also logged into its default folder; {removed} line(s) removed there");
    }
}

#[cfg(windows)]
fn default_logs_root() -> Option<PathBuf> {
    let program_data = std::env::var_os("ProgramData")?;
    Some(PathBuf::from(program_data).join(ACRONIS_DEFAULT_LOGS))
}

#[cfg(not(windows))]
fn default_logs_root() -> Option<PathBuf> {
    None
}

/// Every file under `dir`, at any depth.
fn log_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(d) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                files.push(entry.path());
            }
        }
    }
    files
}

fn read_log(file: &Path) -> Option<String> {
    let len = std::fs::metadata(file).ok()?.len();
    if len > MAX_LOG_BYTES {
        return None;
    }
    Some(decode(&std::fs::read(file).ok()?))
}

/// A log's text: Windows Installer's are UTF-16 (little-endian, with a BOM), Acronis'
/// own UTF-8. Pure.
pub(crate) fn decode(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(bytes).into_owned()
}

/// `text` without the lines that hold the token: its value (any case), or a line naming
/// it, as the installer's `name:'REGISTRATION_TOKEN' value:'…'` or a command line's
/// `--reg-token`. Returns the text and how many lines were replaced. Pure.
pub(crate) fn redact(text: &str, token: &str) -> (String, usize) {
    let token = token.trim().to_ascii_lowercase();
    let mut removed = 0;
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let lower = line.to_ascii_lowercase();
        let holds = (!token.is_empty() && lower.contains(&token))
            || lower.contains("registration_token")
            || lower.contains("reg-token")
            || lower.contains("reg_token");
        if holds {
            removed += 1;
            out.push_str(REDACTED);
            out.push_str(if line.ends_with("\r\n") { "\r\n" } else if line.ends_with('\n') { "\n" } else { "" });
        } else {
            out.push_str(line);
        }
    }
    (out, removed)
}

/// The folder's security descriptor in SDDL, which reads the same in every language.
#[cfg(windows)]
fn folder_sddl(dir: &Path) -> Option<String> {
    let command = format!(
        "Import-Module (Join-Path $PSHOME 'Modules\\Microsoft.PowerShell.Security\\Microsoft.PowerShell.Security.psd1'); \
         (Get-Acl -LiteralPath '{}').Sddl",
        dir.to_string_lossy().replace('\'', "''")
    );
    let out = crate::assessment::platform::win::run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &command],
    )?;
    let sddl = out.trim();
    (!sddl.is_empty()).then(|| sddl.to_string())
}

#[cfg(not(windows))]
fn folder_sddl(_dir: &Path) -> Option<String> {
    None
}

/// SYSTEM and the Administrators group, as SDDL writes them.
const ADMIN_SIDS: &[&str] = &["SY", "BA", "S-1-5-18", "S-1-5-32-544"];

/// Whether a folder's SDDL lets only SYSTEM and administrators in: owned by one of them,
/// a DACL whose every entry is an allow for one of them, and nothing else (no deny, no
/// conditional, no other account, no null DACL). Pure.
pub(crate) fn admins_only(sddl: &str) -> bool {
    let owner = section(sddl, "O:").map(|o| o.trim());
    if !owner.is_some_and(|o| ADMIN_SIDS.contains(&o)) {
        return false;
    }
    let Some(dacl) = section(sddl, "D:") else { return false };
    let Some(first) = dacl.find('(') else { return false }; // no entry: nobody, or a null DACL
    if dacl[..first].contains("NO_ACCESS_CONTROL") {
        return false;
    }
    let mut aces = 0;
    let mut rest = &dacl[first..];
    while let Some(open) = rest.find('(') {
        let Some(close) = rest[open..].find(')') else { return false };
        let ace = &rest[open + 1..open + close];
        let fields: Vec<&str> = ace.split(';').collect();
        if fields.len() != 6 || fields[0] != "A" || !ADMIN_SIDS.contains(&fields[5].trim()) {
            return false;
        }
        aces += 1;
        rest = &rest[open + close + 1..];
    }
    aces > 0 && rest.trim().is_empty()
}

/// The part of an SDDL string after `tag` (`O:`, `G:`, `D:`, `S:`), up to the next tag
/// outside parentheses. Pure.
fn section<'a>(sddl: &'a str, tag: &str) -> Option<&'a str> {
    let bytes = sddl.as_bytes();
    let mut depth = 0;
    let mut start = None;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ if depth == 0 && bytes.get(i + 1) == Some(&b':') && b.is_ascii_uppercase() => {
                if let Some(s) = start {
                    return Some(&sddl[s..i]);
                }
                if sddl[i..].starts_with(tag) {
                    start = Some(i + tag.len());
                }
            }
            _ => {}
        }
    }
    start.map(|s| &sddl[s..])
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "AB12-CD34-EF56";

    #[test]
    fn removes_every_line_that_holds_the_token() {
        let log = "2026-11-30 start\r\n\
                   name:'REGISTRATION_TOKEN' value:'AB12-CD34-EF56'\r\n\
                   args: --quiet --registration by-token --reg-token ab12-cd34-ef56 --reg-address x\r\n\
                   registered with token AB12-CD34-EF56 ok\n\
                   done";
        let (clean, removed) = redact(log, TOKEN);
        assert_eq!(removed, 3);
        assert!(!clean.to_ascii_lowercase().contains(&TOKEN.to_ascii_lowercase()));
        assert!(clean.starts_with("2026-11-30 start\r\n"));
        assert!(clean.ends_with("done"));
        assert_eq!(clean.lines().count(), 5, "every line keeps its place");
    }

    #[test]
    fn a_log_without_the_token_is_unchanged() {
        let log = "a\nb\r\nc";
        assert_eq!(redact(log, TOKEN), (log.to_string(), 0));
        assert_eq!(redact(log, "").1, 0);
    }

    #[test]
    fn reads_utf16_windows_installer_logs_and_utf8_ones() {
        let mut utf16 = vec![0xFF, 0xFE];
        for u in "x REGISTRATION_TOKEN y".encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(decode(&utf16), "x REGISTRATION_TOKEN y");
        assert_eq!(decode(b"\xEF\xBB\xBFplain"), "plain");
        assert_eq!(decode(b"plain"), "plain");
        assert_eq!(redact(&decode(&utf16), TOKEN).1, 1);
    }

    #[test]
    fn admins_only_accepts_system_and_administrators_alone() {
        // What icacls /inheritance:r /grant:r SYSTEM and Administrators leaves, then a child of it.
        assert!(admins_only("O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        assert!(admins_only("O:SYG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)"));
        assert!(admins_only("O:S-1-5-18G:S-1-5-18D:P(A;OICI;FA;;;S-1-5-32-544)S:AI"));
    }

    #[test]
    fn admins_only_refuses_anyone_else_or_anything_unusual() {
        // The installer's default folder (the WP-578 icacls check): NETWORK SERVICE reads it.
        assert!(!admins_only("O:BAG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;NS)"));
        assert!(!admins_only("O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"));
        assert!(!admins_only("O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;WD)"));
        assert!(!admins_only("O:S-1-5-21-1-2-3-1001G:SYD:PAI(A;OICI;FA;;;SY)"), "owned by a user");
        assert!(!admins_only("O:BAG:SYD:PAI(D;OICI;FA;;;BU)(A;OICI;FA;;;SY)"), "a deny entry");
        assert!(!admins_only("O:BAG:SYD:NO_ACCESS_CONTROL"), "a null DACL lets everyone in");
        assert!(!admins_only("O:BAG:SY"), "no DACL");
        assert!(!admins_only("O:BAG:SYD:P"), "no entry");
        assert!(!admins_only("O:BAG:SYD:PAI(A;OICI;FA;;;SY"), "unterminated");
        assert!(!admins_only(""));
    }

    #[test]
    fn reads_each_section_of_an_sddl() {
        let sddl = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)S:AI(AU;FA;FA;;;WD)";
        assert_eq!(section(sddl, "O:"), Some("BA"));
        assert_eq!(section(sddl, "G:"), Some("SY"));
        assert_eq!(section(sddl, "D:"), Some("PAI(A;OICI;FA;;;SY)"));
        assert_eq!(section(sddl, "S:"), Some("AI(AU;FA;FA;;;WD)"));
        assert_eq!(section("O:BA", "D:"), None);
    }

    #[test]
    fn leftover_logs_of_a_staging_folder_are_deleted_and_nothing_else() {
        let tmp = std::env::temp_dir();
        let ours = tmp.join(format!("{}578-{}", super::super::install::STAGING_PREFIX, std::process::id()));
        let other = tmp.join(format!("not-ours-578-{}", std::process::id()));
        std::fs::create_dir_all(ours.join("logs")).unwrap();
        std::fs::write(ours.join("BackupAgentInstaller.exe"), b"x").unwrap();
        std::fs::create_dir_all(other.join("logs")).unwrap();

        remove_leftovers();

        assert!(!ours.join("logs").exists());
        assert!(ours.join("BackupAgentInstaller.exe").exists(), "the staged installer is kept");
        assert!(other.join("logs").exists());
        let _ = std::fs::remove_dir_all(&ours);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn finishing_deletes_the_logs_and_keeps_a_redacted_copy_only_of_a_failure() {
        let base = std::env::temp_dir().join(format!("wi-578-test-{}", std::process::id()));
        let logs = base.join("logs");
        std::fs::create_dir_all(logs.join("sub")).unwrap();
        std::fs::write(logs.join("bootstrapper.log"), format!("a\nname:'REGISTRATION_TOKEN' value:'{TOKEN}'\nb\n")).unwrap();
        std::fs::write(logs.join("sub").join("msi.log"), "c\n").unwrap();

        finish(&logs, TOKEN, false, SystemTime::now());
        assert!(!logs.exists(), "deleted once installed");

        std::fs::create_dir_all(&logs).unwrap();
        std::fs::write(logs.join("bootstrapper.log"), format!("a\nname:'REGISTRATION_TOKEN' value:'{TOKEN}'\nb\n")).unwrap();
        finish(&logs, TOKEN, true, SystemTime::now());
        assert!(!logs.exists(), "deleted once failed");
        let kept = hbb_common::config::Config::log_path().join(SUPPORT_COPY_DIR).join("bootstrapper.log");
        let copy = std::fs::read_to_string(&kept).unwrap();
        assert!(!copy.contains(TOKEN));
        assert!(copy.starts_with("a\n") && copy.ends_with("b\n"));
        let _ = std::fs::remove_dir_all(hbb_common::config::Config::log_path().join(SUPPORT_COPY_DIR));
        let _ = std::fs::remove_dir_all(&base);
    }
}
