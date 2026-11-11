// Collector inventory. Adding a collector = a new file here + one push line + a
// CollectorId variant. Existing collectors are never edited (Open/Closed).

pub mod accounts;
pub mod certificates;
pub mod device;
pub mod edr;
pub mod installed_apps;
pub mod network_devices;
pub mod open_ports;
pub mod os;
pub mod remote_access;
pub mod scheduled_tasks;
pub mod security;
pub mod services;
pub mod shares;
pub mod startup;
pub mod storage;
pub mod updates;
pub mod speed_test;
pub mod wifi;

use std::sync::Arc;

use super::collector::Collector;

pub fn register(v: &mut Vec<Arc<dyn Collector>>) {
    v.push(Arc::new(device::DeviceCollector));
    v.push(Arc::new(os::OsCollector));
    v.push(Arc::new(security::SecurityCollector));
    v.push(Arc::new(updates::UpdatesCollector));
    v.push(Arc::new(storage::StorageCollector));
    v.push(Arc::new(remote_access::RemoteAccessCollector));
    v.push(Arc::new(open_ports::OpenPortsCollector));
    v.push(Arc::new(startup::StartupCollector));
    v.push(Arc::new(accounts::AccountsCollector));
    v.push(Arc::new(installed_apps::InstalledAppsCollector));
    v.push(Arc::new(services::ServicesCollector));
    v.push(Arc::new(shares::SharesCollector));
    v.push(Arc::new(certificates::CertificatesCollector));
    v.push(Arc::new(scheduled_tasks::ScheduledTasksCollector));
    v.push(Arc::new(network_devices::NetworkDevicesCollector));
    v.push(Arc::new(edr::EdrCollector));
    v.push(Arc::new(wifi::WifiCollector));
    v.push(Arc::new(speed_test::SpeedTestCollector));
}
