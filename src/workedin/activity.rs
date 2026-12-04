// What the Assistant is busy with, so it never updates itself in the middle of it
// (WP-83). The update runs in the service's `--server` process, which sees its own
// connections, scans and agent installs directly. The window is a separate process:
// while it runs a scan or speed test itself it holds a short lease on the service over
// IPC, renewed while the scan lasts, so a crashed window never blocks updates for long.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// Scans (speed test included) running in this process.
static SCANS: AtomicUsize = AtomicUsize::new(0);
/// In the service: the window's lease, ms since the epoch.
static WINDOW_BUSY_UNTIL_MS: AtomicU64 = AtomicU64::new(0);

/// How long one lease lasts, and how often the window renews it.
const LEASE_SECS: u64 = 90;
const RENEW_SECS: u64 = 30;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Held for as long as a scan runs.
pub struct ScanGuard(());

impl Drop for ScanGuard {
    fn drop(&mut self) {
        SCANS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Mark a scan as running until the guard is dropped.
pub fn scan() -> ScanGuard {
    if SCANS.fetch_add(1, Ordering::SeqCst) == 0 && !crate::is_server() {
        hold_window_lease();
    }
    ScanGuard(())
}

/// In the window: tell the service it's busy, now and every `RENEW_SECS` until no scan
/// runs here. Best effort: with no service there is nothing to update anyway.
fn hold_window_lease() {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    std::thread::spawn(|| {
        while SCANS.load(Ordering::SeqCst) > 0 {
            crate::ipc::workedin_busy_lease(LEASE_SECS).ok();
            std::thread::sleep(std::time::Duration::from_secs(RENEW_SECS));
        }
    });
}

/// In the service: the window holds a lease for `secs` from now.
pub fn on_window_lease(secs: u64) {
    let until = now_ms().saturating_add(secs.min(LEASE_SECS).saturating_mul(1000));
    WINDOW_BUSY_UNTIL_MS.fetch_max(until, Ordering::SeqCst);
}

/// What's going on right now, as this (service) process sees it.
pub fn snapshot() -> workedin_update::activity::Activity {
    workedin_update::activity::Activity {
        // Remote control, file transfer and port forwarding are all connections.
        incoming_connections: crate::Connection::alive_conns().len(),
        outgoing_sessions: outgoing_sessions(),
        scan_running: SCANS.load(Ordering::SeqCst) > 0,
        security_install_running: super::install::busy() || super::backup::busy(),
        window_busy_until_ms: WINDOW_BUSY_UNTIL_MS.load(Ordering::SeqCst),
    }
}

/// Sessions the window opened to other computers (an expert's), as it reports them to
/// the service.
fn outgoing_sessions() -> usize {
    #[cfg(all(feature = "flutter", not(any(target_os = "android", target_os = "ios"))))]
    return crate::updater::controlling_session_count();
    #[cfg(not(all(feature = "flutter", not(any(target_os = "android", target_os = "ios")))))]
    return 0;
}

pub fn now() -> u64 {
    now_ms()
}
