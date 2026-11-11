// Network device finding rules. Facts in → finding out; no OS access. Objective
// only: we report the LAN inventory the sweep discovered, never advise.

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(NetworkInventory));
}

/// A few example devices are attached as evidence; keep it high-signal.
const MAX_EVIDENCE: usize = 8;

/// NET-001 — informational inventory of devices discovered on the local subnet.
/// Emits only when at least one device was found. Purely factual (device count +
/// a sample of ip/mac/vendor); severity is always Info.
pub struct NetworkInventory;
impl FindingRule for NetworkInventory {
    fn code(&self) -> &'static str {
        "NET-001"
    }
    fn version(&self) -> u16 {
        1
    }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let info = a.network_devices.as_ref()?;
        if info.count == 0 {
            return None;
        }
        let mut finding = Finding::new(
            self.code(),
            self.version(),
            Category::Network,
            Severity::Info,
            "Devices discovered on the local network",
            format!("{} device(s) discovered on the local subnet.", info.count),
        )
        // The whole subnet's count: only a few devices are attached as evidence.
        .with_param("count", info.count);
        for d in info.devices.iter().take(MAX_EVIDENCE) {
            let vendor = d.vendor.as_deref().unwrap_or("unknown vendor");
            finding = finding.with_evidence(format!("{} — {} ({})", d.ip, d.mac, vendor));
        }
        Some(finding)
    }
}
