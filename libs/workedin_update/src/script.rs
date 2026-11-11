//! The watchdog that applies an update on Windows. The installer stops and replaces the
//! service that started it, so the install can't be watched from inside the Assistant:
//! the service writes this PowerShell script and runs it as a one-off SYSTEM scheduled
//! task, which outlives the swap. The script installs the new MSI, waits for the new
//! version's service to come up and say so (it writes its version to `healthy.txt`), and
//! otherwise reinstalls the previous MSI (twice if it has to). An install that needs a
//! restart isn't rolled back. It ends by writing one line to
//! `update-result.txt` (see `state::InstallResult`) and deleting its task.

/// Everything the script needs; paths are absolute.
#[derive(Debug, Clone)]
pub struct Watchdog<'a> {
    pub dir: &'a str,
    pub new_msi: &'a str,
    pub new_version: &'a str,
    pub previous_msi: &'a str,
    pub previous_version: &'a str,
    /// The Windows service the MSI installs (the app name).
    pub service: &'a str,
    pub task_name: &'a str,
    /// How long the new version has to come up before it's rolled back.
    pub healthy_within_secs: u64,
}

pub const HEALTHY_FILE: &str = "healthy.txt";
pub const RESULT_FILE: &str = "update-result.txt";

/// A PowerShell single-quoted literal: nothing inside is interpreted except `'`, which
/// is doubled.
fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Characters a path may contain to be written into the script and into msiexec's
/// arguments. The paths are ours (Program Files), so anything else means something is off.
fn is_plain_path(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_ascii_alphanumeric() || " \\:._-()".contains(c))
}

fn is_plain_version(v: &str) -> bool {
    crate::version::parse(v).is_some() && !v.contains(char::is_whitespace)
}

impl Watchdog<'_> {
    pub fn render(&self) -> Result<String, String> {
        for (what, p) in [("folder", self.dir), ("new installer", self.new_msi), ("previous installer", self.previous_msi)] {
            if !is_plain_path(p) {
                return Err(format!("unexpected {what} path {p:?}"));
            }
        }
        for v in [self.new_version, self.previous_version] {
            if !is_plain_version(v) {
                return Err(format!("unexpected version {v:?}"));
            }
        }
        if !is_plain_path(self.service) || !is_plain_path(self.task_name) {
            return Err("unexpected service or task name".to_string());
        }
        Ok(format!(
            r#"# Workedin Assistant update {prev_v} -> {new_v} (WP-83). Written by the Assistant's service.
$ErrorActionPreference = 'Continue'
$dir = {dir}
$newMsi = {new_msi}
$newVersion = {new_v_q}
$prevMsi = {prev_msi}
$prevVersion = {prev_v_q}
$service = {service}
$task = {task}
$healthy = Join-Path $dir '{healthy_file}'
$result = Join-Path $dir '{result_file}'
$log = Join-Path $dir 'update.log'

function Log([string]$m) {{ Add-Content -LiteralPath $log -Value ((Get-Date).ToString('o') + ' ' + $m) }}
function Result([string]$r) {{ Set-Content -LiteralPath $result -Value $r -Encoding Ascii }}
# No tray from here: it would run as SYSTEM. The new service starts the signed-in
# person's tray itself.
function Install([string]$msi, [string]$version) {{
  $msiLog = Join-Path $dir ('install-' + $version + '.log')
  $arguments = '/i "' + $msi + '" /qn /norestart LAUNCH_TRAY_APP=N /l*v "' + $msiLog + '"'
  $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList $arguments -Wait -PassThru
  return $p.ExitCode
}}

# 0 is done; 3010 and 1641 are done but need a restart (1641: Windows Installer started
# it), so the new version may only come up after it.
function Done([int]$c) {{ return ($c -eq 0 -or $c -eq 3010 -or $c -eq 1641) }}
function Restart([int]$c) {{ return ($c -eq 3010 -or $c -eq 1641) }}

Remove-Item -LiteralPath $healthy -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $result -ErrorAction SilentlyContinue
Log ('installing ' + $newVersion + ' over ' + $prevVersion)
$code = Install $newMsi $newVersion
Log ('installer exit code ' + $code)
if (-not (Done $code)) {{
  # Windows Installer undid the failed install: the previous version is still there.
  Start-Service -Name $service -ErrorAction SilentlyContinue
  Result ('failed ' + $newVersion + ' ' + $code)
}} else {{
  $deadline = (Get-Date).AddSeconds({within})
  $up = $false
  while ((Get-Date) -lt $deadline) {{
    $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
    $said = Get-Content -LiteralPath $healthy -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($svc -and $svc.Status -eq 'Running' -and "$said".Trim() -eq $newVersion) {{ $up = $true; break }}
    Start-Sleep -Seconds 10
  }}
  if ($up) {{
    Log ($newVersion + ' is up')
    Result ('installed ' + $newVersion)
  }} elseif (Restart $code) {{
    # Not up because it's waiting for the restart: no rollback, the version that comes
    # up after it says how it went.
    Log ($newVersion + ' waits for a restart')
    Result ('restart-pending ' + $newVersion + ' ' + $code)
  }} else {{
    Log ($newVersion + ' did not come up; restoring ' + $prevVersion)
    $code = Install $prevMsi $prevVersion
    Log ('rollback installer exit code ' + $code)
    if (-not (Done $code)) {{
      Log 'retrying the rollback once'
      Start-Sleep -Seconds 30
      $code = Install $prevMsi $prevVersion
      Log ('rollback installer exit code ' + $code)
    }}
    Start-Service -Name $service -ErrorAction SilentlyContinue
    if (Done $code) {{
      Result ('rolled-back ' + $newVersion)
    }} else {{
      Result ('rollback-failed ' + $newVersion + ' ' + $code)
    }}
  }}
}}
schtasks.exe /Delete /TN $task /F | Out-Null
"#,
            prev_v = self.previous_version,
            new_v = self.new_version,
            dir = ps_quote(self.dir),
            new_msi = ps_quote(self.new_msi),
            new_v_q = ps_quote(self.new_version),
            prev_msi = ps_quote(self.previous_msi),
            prev_v_q = ps_quote(self.previous_version),
            service = ps_quote(self.service),
            task = ps_quote(self.task_name),
            healthy_file = HEALTHY_FILE,
            result_file = RESULT_FILE,
            within = self.healthy_within_secs,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watchdog() -> Watchdog<'static> {
        Watchdog {
            dir: r"C:\Program Files\Workedin Assistant Updates",
            new_msi: r"C:\Program Files\Workedin Assistant Updates\workedin-assistant-1.4.3-x86_64.msi",
            new_version: "1.4.3",
            previous_msi: r"C:\Program Files\Workedin Assistant Updates\workedin-assistant-1.4.2-x86_64.msi",
            previous_version: "1.4.2",
            service: "workedin-assistant",
            task_name: "Workedin Assistant update",
            healthy_within_secs: 300,
        }
    }

    #[test]
    fn the_script_installs_waits_and_rolls_back() {
        let s = watchdog().render().unwrap();
        assert!(s.contains(r"$newMsi = 'C:\Program Files\Workedin Assistant Updates\workedin-assistant-1.4.3-x86_64.msi'"));
        assert!(s.contains("$prevVersion = '1.4.2'"));
        assert!(s.contains("AddSeconds(300)"));
        assert!(s.contains("LAUNCH_TRAY_APP=N"));
        // Each outcome ends in one result line the service understands.
        for line in [
            "'failed ' + $newVersion",
            "'installed ' + $newVersion",
            "'rolled-back ' + $newVersion",
            "'rollback-failed ' + $newVersion + ' ' + $code",
            "'restart-pending ' + $newVersion + ' ' + $code",
        ] {
            assert!(s.contains(line), "missing {line}");
        }
        assert!(s.contains("schtasks.exe /Delete /TN $task /F"));
        // A restart needed isn't a failure, and the rollback is tried twice.
        assert!(s.contains("$c -eq 0 -or $c -eq 3010 -or $c -eq 1641"));
        assert_eq!(s.matches("$code = Install $prevMsi $prevVersion").count(), 2);
        // The braces of the PowerShell blocks survived the formatting.
        assert_eq!(s.matches('{').count(), s.matches('}').count());
    }

    #[test]
    fn quotes_are_doubled() {
        assert_eq!(ps_quote("it's"), "'it''s'");
    }

    #[test]
    fn anything_unexpected_in_a_path_or_version_is_refused() {
        let mut w = watchdog();
        w.new_msi = r"C:\x\a'; Remove-Item C:\ -Recurse; '.msi";
        assert!(w.render().is_err());
        let mut w = watchdog();
        w.new_msi = r#"C:\x\a" /quiet TRANSFORMS="evil.mst.msi"#;
        assert!(w.render().is_err());
        let mut w = watchdog();
        w.previous_version = "1.4.2 x";
        assert!(w.render().is_err());
        let mut w = watchdog();
        w.new_version = "1.4.3-rc.1";
        assert!(w.render().is_err());
    }
}
