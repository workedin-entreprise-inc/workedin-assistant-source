// Remote Access collector — RDP enabled/port, Network Level Authentication, and
// WinRM service state, all from the registry. High-value security inputs; facts
// only (the rules decide if an open RDP without NLA is a problem).

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;

pub struct RemoteAccessCollector;

#[async_trait]
impl Collector for RemoteAccessCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::RemoteAccess,
            name: "Remote Access",
            category: Category::Security,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 30,
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| {
                CollectorOutput::Failed(CollectorError::unexpected(
                    "remote-access collector task panicked",
                ))
            })
    }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::facts::{RemoteAccessInformation, Tri};
    use crate::assessment::platform::win;

    // RDP enabled: fDenyTSConnections 0 = allowed, 1 = denied.
    let rdp_enabled = match win::reg_u32(
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    ) {
        Some(0) => Tri::On,
        Some(_) => Tri::Off,
        None => Tri::Unknown,
    };

    // NLA required: UserAuthentication 1 = required.
    let nla_required = match win::reg_u32(
        r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
        "UserAuthentication",
    ) {
        Some(1) => Tri::On,
        Some(0) => Tri::Off,
        _ => Tri::Unknown,
    };

    let rdp_port = win::reg_u32(
        r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
        "PortNumber",
    );

    // WinRM: the service Start value (2 = automatic, 3 = manual, 4 = disabled).
    let winrm_enabled = match win::reg_u32(r"SYSTEM\CurrentControlSet\Services\WinRM", "Start") {
        Some(2) => Tri::On,
        Some(_) => Tri::Off,
        None => Tri::Unknown,
    };

    let info = RemoteAccessInformation {
        rdp_enabled,
        nla_required,
        rdp_port,
        winrm_enabled,
    };
    CollectorOutput::Facts(CollectorFacts::RemoteAccess(info))
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Remote Access collector is Windows-only in V1".to_owned())
}
