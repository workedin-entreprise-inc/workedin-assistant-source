// Inventory of all collectors. A new collector = one push in collectors/mod.rs
// + one CollectorId variant (existing collectors untouched).

use std::sync::Arc;

use super::collector::{Collector, CollectorId};

pub struct CollectorRegistry {
    collectors: Vec<Arc<dyn Collector>>,
}

impl CollectorRegistry {
    pub fn built() -> Self {
        let mut v: Vec<Arc<dyn Collector>> = Vec::new();
        super::collectors::register(&mut v);
        Self { collectors: v }
    }

    /// Keep only the collectors named by the profile, in registry order.
    pub fn select(self, ids: &[CollectorId]) -> Vec<Arc<dyn Collector>> {
        self.collectors
            .into_iter()
            .filter(|c| ids.contains(&c.meta().id))
            .collect()
    }
}
