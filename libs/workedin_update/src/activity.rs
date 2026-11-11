//! Whether the computer is idle enough to update. An update restarts the Assistant,
//! which would cut a remote session or file transfer, stop a scan or speed test half
//! way, or leave a security agent half installed.

/// What's going on right now, as the service sees it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Activity {
    /// Incoming connections: remote control, file transfer, port forward.
    pub incoming_connections: usize,
    /// Sessions this computer's own window opened to another computer.
    pub outgoing_sessions: usize,
    /// A scan (and its speed test) running in this process.
    pub scan_running: bool,
    /// A security agent install or removal in progress.
    pub security_install_running: bool,
    /// The Assistant's window said it's busy (a scan or speed test it runs itself) until
    /// this time, in ms since the epoch. 0 = never.
    pub window_busy_until_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    RemoteSession,
    OutgoingSession,
    Scan,
    SecurityInstall,
    Window,
}

impl Busy {
    pub fn as_str(self) -> &'static str {
        match self {
            Busy::RemoteSession => "a remote session or file transfer",
            Busy::OutgoingSession => "a session to another computer",
            Busy::Scan => "a scan",
            Busy::SecurityInstall => "a security agent install",
            Busy::Window => "a scan or speed test in the Assistant's window",
        }
    }
}

impl Activity {
    /// Everything that stops an update now; empty when the computer is idle.
    pub fn busy(&self, now_ms: u64) -> Vec<Busy> {
        let mut reasons = Vec::new();
        if self.incoming_connections > 0 {
            reasons.push(Busy::RemoteSession);
        }
        if self.outgoing_sessions > 0 {
            reasons.push(Busy::OutgoingSession);
        }
        if self.scan_running {
            reasons.push(Busy::Scan);
        }
        if self.security_install_running {
            reasons.push(Busy::SecurityInstall);
        }
        if self.window_busy_until_ms > now_ms {
            reasons.push(Busy::Window);
        }
        reasons
    }

    pub fn is_idle(&self, now_ms: u64) -> bool {
        self.busy(now_ms).is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_only_when_nothing_is_going_on() {
        assert!(Activity::default().is_idle(1_000));
        let cases = [
            (Activity { incoming_connections: 1, ..Default::default() }, Busy::RemoteSession),
            (Activity { outgoing_sessions: 2, ..Default::default() }, Busy::OutgoingSession),
            (Activity { scan_running: true, ..Default::default() }, Busy::Scan),
            (Activity { security_install_running: true, ..Default::default() }, Busy::SecurityInstall),
            (Activity { window_busy_until_ms: 2_000, ..Default::default() }, Busy::Window),
        ];
        for (a, why) in cases {
            assert_eq!(a.busy(1_000), vec![why]);
        }
    }

    #[test]
    fn the_windows_busy_lease_expires() {
        // The window renews its lease while busy; if it crashes, the lease runs out.
        let a = Activity { window_busy_until_ms: 2_000, ..Default::default() };
        assert!(!a.is_idle(1_999));
        assert!(a.is_idle(2_000));
    }
}
