// Remote-access finding rules. Facts in → finding out; no OS access. RDP being
// enabled is reportable; RDP enabled *without* NLA is the higher-severity case.

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::facts::Tri;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(RdpEnabled));
    v.push(Box::new(RdpWithoutNla));
}

/// RDP-001 — Remote Desktop is enabled.
pub struct RdpEnabled;
impl FindingRule for RdpEnabled {
    fn code(&self) -> &'static str { "RDP-001" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        match a.remote_access.as_ref()?.rdp_enabled {
            Tri::On => Some(
                Finding::new(
                    self.code(), self.version(), Category::Security, Severity::Medium,
                    "Remote Desktop is enabled",
                    "RDP is accepting incoming connections on this device.".to_string(),
                ),
            ),
            _ => None,
        }
    }
}

/// RDP-002 — RDP is enabled but Network Level Authentication is not required.
pub struct RdpWithoutNla;
impl FindingRule for RdpWithoutNla {
    fn code(&self) -> &'static str { "RDP-002" }
    fn version(&self) -> u16 { 1 }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let r = a.remote_access.as_ref()?;
        if r.rdp_enabled == Tri::On && r.nla_required == Tri::Off {
            Some(
                Finding::new(
                    self.code(), self.version(), Category::Security, Severity::High,
                    "Remote Desktop allows connections without Network Level Authentication",
                    "RDP is enabled and does not require NLA, so authentication happens after a session is established.".to_string(),
                ),
            )
        } else {
            None
        }
    }
}
