// Open-port finding rules. Facts in → finding out; no OS access. Objective only:
// we report which sensitive services are reachable over the network, never advise.

use std::collections::BTreeSet;

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(SensitivePortExposed));
}

/// Well-known ports worth surfacing when reachable off-host. Deliberately curated
/// (not "every 0.0.0.0 listener") to stay high-signal — RPC/135 and ephemeral
/// ports are intentionally excluded as they are universal and low-value.
fn port_label(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "FTP",
        23 => "Telnet",
        139 => "NetBIOS",
        445 => "SMB",
        1433 => "MSSQL",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        5900 => "VNC",
        5985 => "WinRM (HTTP)",
        5986 => "WinRM (HTTPS)",
        _ => return None,
    })
}

/// A listener is reachable off-host unless it is bound to the loopback interface.
pub fn is_loopback(addr: &str) -> bool {
    let a = addr.trim();
    a == "127.0.0.1" || a == "::1" || a == "[::1]" || a.starts_with("127.")
}

/// PORT-001 — one or more sensitive services are listening on a network-reachable
/// address. Aggregates them as evidence (deduped across IPv4/IPv6/LAN bindings).
pub struct SensitivePortExposed;
impl FindingRule for SensitivePortExposed {
    fn code(&self) -> &'static str { "PORT-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let listeners = &a.open_ports.as_ref()?.listeners;
        // Dedup by "LABEL (port/proto)" so the same service on 0.0.0.0 + [::] + LAN
        // IP is reported once.
        let mut exposed: BTreeSet<String> = BTreeSet::new();
        for l in listeners {
            if is_loopback(&l.local_addr) {
                continue;
            }
            if let Some(label) = port_label(l.port) {
                exposed.insert(format!("{label} ({}/{})", l.port, l.proto));
            }
        }
        if exposed.is_empty() {
            return None;
        }
        let mut finding = Finding::new(
            self.code(), self.version(), Category::Network, Severity::Medium,
            "Sensitive services exposed to the network",
            format!(
                "{} sensitive service port(s) are listening on a network-reachable address.",
                exposed.len()
            ),
        )
        .with_param("count", exposed.len());
        for e in exposed {
            finding = finding.with_evidence(e);
        }
        Some(finding)
    }
}
