// Central inventory of finding rules. Adding a rule = one push line here + a
// struct in the matching rules_*.rs (Open/Closed; existing rules untouched).

use super::{
    rules_accounts, rules_certificates, rules_edr, rules_network, rules_os, rules_ports,
    rules_remote_access, rules_scheduled_tasks, rules_security, rules_services, rules_shares,
    rules_startup, rules_storage, rules_updates, rules_wifi, FindingRule,
};

pub fn all_rules() -> Vec<Box<dyn FindingRule>> {
    let mut v: Vec<Box<dyn FindingRule>> = Vec::new();
    rules_os::register(&mut v);
    rules_security::register(&mut v);
    rules_updates::register(&mut v);
    rules_storage::register(&mut v);
    rules_remote_access::register(&mut v);
    rules_accounts::register(&mut v);
    rules_ports::register(&mut v);
    rules_startup::register(&mut v);
    rules_services::register(&mut v);
    rules_shares::register(&mut v);
    rules_certificates::register(&mut v);
    rules_scheduled_tasks::register(&mut v);
    rules_network::register(&mut v);
    rules_edr::register(&mut v);
    rules_wifi::register(&mut v);
    v
}
