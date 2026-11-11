// Windows Updates collector — automatic-update policy, last install/search time,
// and a pending-reboot flag, from the WindowsUpdate registry. When the registry's
// last-install time is absent (recent Windows), it's read from Windows Update
// history, then the hotfix list (WP-63). Facts only; pending-count enumeration via
// the WUA COM API is a future enrichment.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;

pub struct UpdatesCollector;

#[async_trait]
impl Collector for UpdatesCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::Updates,
            name: "Windows Updates",
            category: Category::Updates,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 1500, // registry; Windows Update history when the registry key is absent (WP-63)
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| {
                CollectorOutput::Failed(CollectorError::unexpected("updates collector task panicked"))
            })
    }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::facts::WindowsUpdatesInformation;
    use crate::assessment::platform::win;

    let au_option = win::reg_u32(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update",
        "AUOptions",
    );
    // The Results\Install key was removed in recent Windows versions; when it's absent,
    // read the latest successful install from Windows Update history, then from the
    // installed hotfixes (WP-63).
    let last_install_time = win::reg_string(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install",
        "LastSuccessTime",
    )
    .or_else(last_install_from_history);
    let last_search_time = win::reg_string(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Detect",
        "LastSuccessTime",
    );
    let pending_reboot = win::reg_key_exists(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
    );

    let last_install_age_days = last_install_time.as_deref().and_then(parse_age_days);

    let info = WindowsUpdatesInformation {
        au_option,
        last_install_time,
        last_install_age_days,
        last_search_time,
        pending_reboot,
    };
    CollectorOutput::Facts(CollectorFacts::Updates(info))
}

/// The newest successful update installation, as `yyyy-MM-dd HH:mm:ss` (UTC).
///
/// Windows Update history first (operation 1 = installation, result 2 = succeeded),
/// skipping Defender definition and platform updates: they install daily and would
/// make an unpatched system look current. Then the newest hotfix's install date.
///
/// Both dates are emitted in UTC so they line up with [`parse_age_days`], which
/// takes "today" from the UTC clock. `IUpdateHistoryEntry.Date` is already UTC
/// (its `Kind` is Unspecified, so we must NOT call `ToUniversalTime()` — that
/// would treat it as local and subtract the offset, shifting the day); `Get-HotFix`
/// `InstalledOn` is a local date, so it IS converted to UTC.
#[cfg(windows)]
fn last_install_from_history() -> Option<String> {
    use crate::assessment::platform::win;
    let script = "$d = $null; \
        try { $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); \
              $n = $s.GetTotalHistoryCount(); \
              <# Cap at the 200 newest history entries; a daily flood of (filtered-out) \
                 Defender definition updates could in theory push the newest real OS \
                 install past that window, but the Get-HotFix fallback below recovers it. #> \
              if ($n -gt 0) { $d = $s.QueryHistory(0, [Math]::Min($n, 200)) | \
                Where-Object { $_.Operation -eq 1 -and $_.ResultCode -eq 2 -and \
                  $_.Title -notmatch 'KB2267602|KB4052623|Security Intelligence|Definition Update|Antimalware' } | \
                Sort-Object Date -Descending | Select-Object -First 1 | \
                ForEach-Object { $_.Date } } } catch { }; \
        if (-not $d) { try { $d = (Get-HotFix | Where-Object InstalledOn | \
                Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn.ToUniversalTime() } catch { } }; \
        if ($d) { $d.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) }";
    win::run("powershell", &["-NoProfile", "-NonInteractive", "-Command", script])
        .and_then(|out| install_date_line(&out))
}

/// The first `yyyy-MM-dd…` line of the PowerShell output, if any. Pure → testable.
pub fn install_date_line(out: &str) -> Option<String> {
    out.lines()
        .map(str::trim)
        .find(|l| parse_age_days(l).is_some())
        .map(str::to_owned)
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Updates collector is Windows-only in V1".to_owned())
}

/// Days between the `yyyy-MM-dd...` date prefix of a WUA timestamp and today (UTC).
/// Pure (no OS access except the clock) so it is unit-testable. None if unparseable.
pub fn parse_age_days(raw: &str) -> Option<u32> {
    let date = raw.get(..10)?; // "yyyy-MM-dd"
    let mut parts = date.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let installed = days_from_civil(y, m, d);
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    let today = now_secs / 86_400;
    Some((today - installed).max(0) as u32)
}

/// Days since 1970-01-01 for a civil (y, m, d) date — Howard Hinnant's algorithm.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
