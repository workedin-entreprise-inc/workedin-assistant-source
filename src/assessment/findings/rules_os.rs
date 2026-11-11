// Operating-system finding rules. Facts in → finding out. No OS access here.

use super::{Finding, FindingRule, Severity};
use crate::assessment::collector::Category;
use crate::assessment::facts::EolStatus;
use crate::assessment::report::Assessment;

pub fn register(v: &mut Vec<Box<dyn FindingRule>>) {
    v.push(Box::new(OsEndOfLife));
}

/// OS-001 — the operating system is end-of-life / approaching end-of-life.
pub struct OsEndOfLife;
impl FindingRule for OsEndOfLife {
    fn code(&self) -> &'static str {
        "OS-001"
    }
    fn version(&self) -> u16 {
        1
    }
    fn evaluate(&self, a: &Assessment) -> Option<Finding> {
        let os = a.os.as_ref()?;
        match os.eol_status {
            EolStatus::EndOfLife => Some(
                Finding::new(
                    self.code(),
                    self.version(),
                    Category::OperatingSystem,
                    Severity::High,
                    "Operating system is end-of-life",
                    format!("{} no longer receives security updates.", os.product_name),
                )
                .with_param("product", os.product_name.clone()),
            ),
            EolStatus::ApproachingEol => Some(
                Finding::new(
                    self.code(),
                    self.version(),
                    Category::OperatingSystem,
                    Severity::Medium,
                    "Operating system is approaching end-of-life",
                    format!("{} will soon stop receiving security updates.", os.product_name),
                )
                .with_param("product", os.product_name.clone()),
            ),
            _ => None,
        }
    }
}
