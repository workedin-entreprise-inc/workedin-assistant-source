// Open Ports collector — listening TCP sockets and bound UDP endpoints with the
// owning PID, parsed from `netstat -ano`. The Win32 GetExtendedTcpTable path is a
// future enrichment; the parser is pure and unit-tested. Facts only.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;
use crate::assessment::facts::ListenerInfo;

/// Hard cap so a pathological host can't produce an unbounded report.
const MAX_LISTENERS: usize = 500;

pub struct OpenPortsCollector;

#[async_trait]
impl Collector for OpenPortsCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::OpenPorts,
            name: "Open Ports",
            category: Category::Network,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 120,
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| {
                CollectorOutput::Failed(CollectorError::unexpected(
                    "open-ports collector task panicked",
                ))
            })
    }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::facts::OpenPortsInformation;
    use crate::assessment::platform::win;

    match win::run("netstat", &["-ano"]) {
        Some(out) => {
            let mut listeners = parse_netstat(&out);
            listeners.truncate(MAX_LISTENERS);
            CollectorOutput::Facts(CollectorFacts::OpenPorts(OpenPortsInformation { listeners }))
        }
        None => CollectorOutput::Failed(CollectorError::unexpected("netstat could not be run")),
    }
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Open Ports collector is Windows-only in V1".to_owned())
}

/// Parse `netstat -ano` output into listening/bound endpoints. Pure (no OS
/// access) so it is unit-testable from captured fixtures.
///
/// TCP rows: `Proto Local Foreign State PID` — only `LISTENING` rows are kept.
/// UDP rows: `Proto Local Foreign PID` (no state) — all are bound endpoints.
pub fn parse_netstat(output: &str) -> Vec<ListenerInfo> {
    let mut out = Vec::new();
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        match tokens.first().copied() {
            Some("TCP") if tokens.len() >= 5 && tokens[3].eq_ignore_ascii_case("LISTENING") => {
                if let Some((addr, port)) = split_addr_port(tokens[1]) {
                    out.push(ListenerInfo {
                        proto: "TCP".to_owned(),
                        local_addr: addr,
                        port,
                        pid: tokens[4].parse().ok(),
                    });
                }
            }
            Some("UDP") if tokens.len() >= 4 => {
                if let Some((addr, port)) = split_addr_port(tokens[1]) {
                    out.push(ListenerInfo {
                        proto: "UDP".to_owned(),
                        local_addr: addr,
                        port,
                        pid: tokens[tokens.len() - 1].parse().ok(),
                    });
                }
            }
            _ => {}
        }
    }
    out
}

/// Split "0.0.0.0:135" / "[::]:445" / "[::1]:5353" into (addr, port).
fn split_addr_port(s: &str) -> Option<(String, u16)> {
    let (addr, port) = s.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    Some((addr.to_owned(), port))
}
