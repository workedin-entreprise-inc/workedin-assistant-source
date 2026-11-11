// Network Devices collector — LAN inventory of hosts on the local /24 subnet.
// Discovers devices with an ACTIVE ping-sweep (to populate the ARP cache) plus a
// read of the ARP table (`arp -a`). Inventory ONLY: IP / MAC / vendor / hostname.
// There is deliberately NO port scanning here — that is the Open Ports collector's
// job on the local host, and off-host port scanning is out of scope. Facts only;
// the parsers (`parse_ipv4_and_mask`, `parse_arp`, `parse_adapter_macs`, `parse_nbtstat_name`,
// `parse_ptr_response`, `parse_nslookup_name`) are pure and unit-tested. Vendor
// comes from the full IEEE OUI registry (embedded via the `mac_oui` crate's
// `with-db` feature); the device name is resolved best-effort across MULTIPLE
// protocols (mDNS + reverse-DNS + NetBIOS + LLMNR), best-name-wins, since NetBIOS
// alone misses non-Windows hosts. Each device also records which source won.

use async_trait::async_trait;
use hbb_common::tokio;
#[cfg(windows)]
use hbb_common::log;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta,
    CollectorOutput,
};
use crate::assessment::error::CollectorError;

/// Hard cap so a large/misconfigured subnet can't produce an unbounded report.
const MAX_DEVICES: usize = 512;

pub struct NetworkDevicesCollector;

#[async_trait]
impl Collector for NetworkDevicesCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::NetworkDevices,
            name: "Network Devices",
            category: Category::Network,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 8000,
            parallel_safe: true,
        }
    }

    async fn collect(&self, ctx: &CollectorContext) -> CollectorOutput {
        let ctx = ctx.clone();
        tokio::task::spawn_blocking(move || collect_blocking(&ctx))
            .await
            .unwrap_or_else(|_| {
                CollectorOutput::Failed(CollectorError::unexpected(
                    "network-devices collector task panicked",
                ))
            })
    }
}

#[cfg(windows)]
fn collect_blocking(ctx: &CollectorContext) -> CollectorOutput {
    use crate::assessment::facts::NetworkDevicesInformation;
    use crate::assessment::platform::win;

    // (a) Determine the primary IPv4 + subnet mask from `ipconfig`.
    let (ip, mask) = match win::run("ipconfig", &[]).as_deref().and_then(parse_ipv4_and_mask) {
        Some(pair) => pair,
        None => {
            // No usable adapter; fall back to whatever ARP already knows.
            log::warn!(
                "network discovery: no gateway/usable adapter found in ipconfig; \
                 reading existing ARP table only"
            );
            let devices = build_devices_from_arp();
            let count = devices.len() as u32;
            return CollectorOutput::Partial(
                CollectorFacts::NetworkDevices(NetworkDevicesInformation {
                    devices,
                    count,
                    local_macs: local_macs(),
                }),
                "could not determine local IPv4/subnet; used existing ARP table only".to_owned(),
            );
        }
    };

    // Only sweep /24 or narrower (<=256 hosts). Anything larger, we skip the
    // active sweep and just read the ARP table that already exists.
    let prefix = mask_to_prefix(mask);
    let mut partial_reason: Option<String> = None;

    if prefix >= 24 {
        // (b) Active sweep over the host range to populate the ARP cache.
        let hosts = host_addresses(ip, mask);
        log::info!(
            "network discovery: selected adapter {ip}/{prefix}; sweeping {} hosts",
            hosts.len()
        );
        sweep(&hosts, ctx);
        if ctx.cancel.is_cancelled() {
            partial_reason = Some("assessment cancelled during network sweep".to_owned());
        } else {
            // Let the sweep's final ARP resolutions settle before reading the table.
            std::thread::sleep(std::time::Duration::from_millis(ARP_SETTLE_MS));
        }
    } else {
        log::info!(
            "network discovery: selected adapter {ip}/{prefix}; subnet too large to \
             sweep, reading existing ARP table only"
        );
        partial_reason = Some(format!(
            "subnet too large to sweep (/{prefix}); reported existing ARP table only"
        ));
    }

    // (c) Read the ARP table and (d) enrich with vendor.
    let mut devices = build_devices_from_arp();
    let count = devices.len() as u32;
    log::info!("network discovery: {count} device(s) on {ip}/{prefix} after sweep");
    devices.truncate(MAX_DEVICES);

    // (e) Enrich with a device/computer name (multi-protocol, best-effort, bounded).
    resolve_hostnames(&mut devices, ctx);

    let info = NetworkDevicesInformation {
        devices,
        count,
        local_macs: local_macs(),
    };
    match partial_reason {
        Some(reason) => CollectorOutput::Partial(CollectorFacts::NetworkDevices(info), reason),
        None => CollectorOutput::Facts(CollectorFacts::NetworkDevices(info)),
    }
}

/// This computer's own adapter MACs, connected or not: another computer may have
/// seen it on any of them. `Get-NetAdapter -IncludeHidden` lists every adapter,
/// hidden and virtual ones included (a Hyper-V switch, Wi-Fi Direct), which
/// `getmac` and `Win32_NetworkAdapter` skip; adapters with no MAC of their own
/// (WAN Miniports, Teredo, Kernel Debug) have an empty one and are left out.
/// `getmac` still covers a computer where the NetAdapter module fails. Empty
/// when neither is readable.
#[cfg(windows)]
fn local_macs() -> Vec<String> {
    use crate::assessment::platform::win;
    let netadapter = win::run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.MacAddress } | \
             Select-Object -ExpandProperty MacAddress",
        ],
    )
    .unwrap_or_default();
    let getmac = win::run("getmac", &["/fo", "csv", "/nh"]).unwrap_or_default();
    parse_adapter_macs(&format!("{netadapter}\n{getmac}"))
}

/// Read `arp -a`, parse dynamic entries, and enrich each with vendor (from the
/// full IEEE OUI registry). Hostnames are resolved separately (NetBIOS) by the
/// caller, since that step needs the cancellation context and a thread pool.
#[cfg(windows)]
fn build_devices_from_arp() -> Vec<crate::assessment::facts::DiscoveredDevice> {
    use crate::assessment::facts::DiscoveredDevice;
    use crate::assessment::platform::win;

    let arp = win::run("arp", &["-a"]).unwrap_or_default();
    parse_arp(&arp)
        .into_iter()
        .map(|(ip, mac)| {
            let vendor = vendor_for_mac(&mac);
            DiscoveredDevice {
                ip,
                mac,
                vendor,
                hostname: None,
                hostname_source: None,
            }
        })
        .collect()
}

#[cfg(not(windows))]
fn collect_blocking(_ctx: &CollectorContext) -> CollectorOutput {
    CollectorOutput::Unsupported("Network Devices collector is Windows-only in V1".to_owned())
}

// --- Sweep -----------------------------------------------------------------

/// Number of ping worker threads. Bounded so a /24 (254 hosts) completes in ~1s
/// with a 200ms timeout without spawning hundreds of processes at once.
#[cfg(windows)]
const SWEEP_WORKERS: usize = 64;

/// Grace period after the sweep before reading `arp -a`. The final pings may still
/// be ARP-resolving when `sweep()` returns; without this, late hosts were dropped
/// and the device count wobbled between otherwise-identical runs.
#[cfg(windows)]
const ARP_SETTLE_MS: u64 = 300;

/// Ping every host address once (result ignored) using a bounded thread pool fed
/// by an mpsc work queue. The point is purely to force the OS to ARP-resolve each
/// live host so the subsequent `arp -a` sees it. Honors `ctx.cancel`.
#[cfg(windows)]
fn sweep(hosts: &[std::net::Ipv4Addr], ctx: &CollectorContext) {
    use std::sync::mpsc;
    use std::sync::Arc;

    if hosts.is_empty() {
        return;
    }

    let (tx, rx) = mpsc::channel::<String>();
    let rx = Arc::new(std::sync::Mutex::new(rx));
    let cancel = ctx.cancel.clone();
    let workers = SWEEP_WORKERS.min(hosts.len());

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let rx = rx.clone();
            let cancel = cancel.clone();
            scope.spawn(move || {
                use crate::assessment::platform::win;
                loop {
                    if cancel.is_cancelled() {
                        return;
                    }
                    // Pull one address; drop the guard before the blocking ping.
                    let next = {
                        let guard = match rx.lock() {
                            Ok(g) => g,
                            Err(_) => return,
                        };
                        guard.recv()
                    };
                    match next {
                        Ok(ip) => {
                            let _ = win::run("ping", &["-n", "1", "-w", "200", &ip]);
                        }
                        Err(_) => return, // queue drained
                    }
                }
            });
        }

        // Feed the queue, checking cancellation between sends.
        for h in hosts {
            if cancel.is_cancelled() {
                break;
            }
            if tx.send(h.to_string()).is_err() {
                break;
            }
        }
        drop(tx); // close the queue so workers exit once drained
    });
}

// --- Subnet math -----------------------------------------------------------

/// Convert a dotted subnet mask into a CIDR prefix length (e.g. 255.255.255.0 → 24).
#[cfg(windows)]
fn mask_to_prefix(mask: std::net::Ipv4Addr) -> u32 {
    u32::from(mask).count_ones()
}

/// Enumerate the usable host addresses on `ip`'s subnet (network + broadcast
/// excluded). Only sensible for /24-or-narrower masks; the caller gates on that.
#[cfg(windows)]
fn host_addresses(ip: std::net::Ipv4Addr, mask: std::net::Ipv4Addr) -> Vec<std::net::Ipv4Addr> {
    use std::net::Ipv4Addr;

    let ip_u = u32::from(ip);
    let mask_u = u32::from(mask);
    let network = ip_u & mask_u;
    let broadcast = network | !mask_u;
    if broadcast <= network + 1 {
        return Vec::new();
    }
    ((network + 1)..broadcast).map(Ipv4Addr::from).collect()
}

// --- Hostname resolution (multi-protocol) ----------------------------------

/// Worker threads for name resolution. Each host does a few short, bounded probes
/// (UDP mDNS/LLMNR with a read timeout + `nslookup`/`nbtstat`); the device list is
/// small (post-ARP, capped at MAX_DEVICES), so a modest pool keeps wall-clock low.
#[cfg(windows)]
const NAME_WORKERS: usize = 32;

/// Per-probe UDP read timeout for mDNS/LLMNR. Kept tight so a non-responding host
/// costs little; `nslookup`/`nbtstat` bring their own (longer) internal timeouts.
#[cfg(windows)]
const UDP_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(300);

/// Resolve `hostname` (+ `hostname_source`) for each device across several
/// protocols, best-name-wins, over a bounded thread pool. Honors `ctx.cancel`.
/// Devices whose name can't be resolved by any protocol are left `None`.
#[cfg(windows)]
fn resolve_hostnames(
    devices: &mut [crate::assessment::facts::DiscoveredDevice],
    ctx: &CollectorContext,
) {
    use std::sync::mpsc;
    use std::sync::Arc;

    if devices.is_empty() || ctx.cancel.is_cancelled() {
        return;
    }

    // Work queue of (index, ip); results come back as (index, name, source).
    let (work_tx, work_rx) = mpsc::channel::<(usize, String)>();
    let work_rx = Arc::new(std::sync::Mutex::new(work_rx));
    let (res_tx, res_rx) = mpsc::channel::<(usize, String, &'static str)>();
    let cancel = ctx.cancel.clone();
    let workers = NAME_WORKERS.min(devices.len());

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let work_rx = work_rx.clone();
            let res_tx = res_tx.clone();
            let cancel = cancel.clone();
            scope.spawn(move || loop {
                if cancel.is_cancelled() {
                    return;
                }
                let next = {
                    let guard = match work_rx.lock() {
                        Ok(g) => g,
                        Err(_) => return,
                    };
                    guard.recv()
                };
                match next {
                    Ok((idx, ip)) => {
                        if let Some((name, source)) = resolve_one(&ip) {
                            let _ = res_tx.send((idx, name, source));
                        }
                    }
                    Err(_) => return, // queue drained
                }
            });
        }

        // Feed the queue, checking cancellation between sends.
        for (idx, dev) in devices.iter().enumerate() {
            if cancel.is_cancelled() {
                break;
            }
            if work_tx.send((idx, dev.ip.clone())).is_err() {
                break;
            }
        }
        drop(work_tx); // close the queue so workers exit once drained
        drop(res_tx); // drop our sender so res_rx ends once workers finish
    });

    // Workers have all joined (scope returned); drain the results.
    for (idx, name, source) in res_rx {
        if let Some(dev) = devices.get_mut(idx) {
            dev.hostname = Some(name);
            dev.hostname_source = Some(source.to_owned());
        }
    }
}

/// Try each name source in priority order and return the first hit with its
/// source tag. Order: mDNS (accurate for Apple/IoT/printers) → reverse-DNS
/// (AD/DHCP-registered names) → NetBIOS (Windows machine names) → LLMNR.
/// Short-circuits, so a fast early hit avoids the slower `nbtstat` probe.
#[cfg(windows)]
fn resolve_one(ip: &str) -> Option<(String, &'static str)> {
    use crate::assessment::platform::win;

    // mDNS reverse PTR (224.0.0.251:5353), unicast-response bit set.
    if let Some(n) = query_ptr_udp(ip, "224.0.0.251", 5353, true, UDP_PROBE_TIMEOUT)
        .as_deref()
        .map(clean_name)
        .filter(|s| !s.is_empty())
    {
        return Some((n, "mdns"));
    }
    // Reverse DNS via the system resolver.
    if let Some(n) = win::run("nslookup", &[ip])
        .as_deref()
        .and_then(parse_nslookup_name)
        .as_deref()
        .map(clean_name)
        .filter(|s| !s.is_empty())
    {
        return Some((n, "rdns"));
    }
    // NetBIOS name table.
    if let Some(n) = win::run("nbtstat", &["-A", ip])
        .as_deref()
        .and_then(parse_nbtstat_name)
    {
        return Some((n, "netbios"));
    }
    // LLMNR reverse PTR (224.0.0.252:5355).
    if let Some(n) = query_ptr_udp(ip, "224.0.0.252", 5355, false, UDP_PROBE_TIMEOUT)
        .as_deref()
        .map(clean_name)
        .filter(|s| !s.is_empty())
    {
        return Some((n, "llmnr"));
    }
    None
}

/// Send a single reverse-PTR query (DNS wire format) for `ip` to a multicast
/// name-resolution group and parse the first PTR answer. Used for both mDNS and
/// LLMNR (same wire format, different group/port). `mdns_qu` sets the mDNS
/// unicast-response bit so the reply comes straight back to our ephemeral socket.
#[cfg(windows)]
fn query_ptr_udp(
    ip: &str,
    group: &str,
    port: u16,
    mdns_qu: bool,
    timeout: std::time::Duration,
) -> Option<String> {
    use std::net::UdpSocket;

    let qname = reverse_ptr_name(ip)?;
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    let query = build_ptr_query(0, &qname, mdns_qu);
    sock.send_to(&query, (group, port)).ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    parse_ptr_response(&buf[..n])
}

/// Build the reverse-lookup name for an IPv4 dotted string, e.g.
/// "192.168.1.5" → "5.1.168.192.in-addr.arpa". None if not a valid IPv4.
pub fn reverse_ptr_name(ip: &str) -> Option<String> {
    let o: Vec<&str> = ip.trim().split('.').collect();
    if o.len() != 4 || o.iter().any(|p| p.parse::<u8>().is_err()) {
        return None;
    }
    Some(format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]))
}

/// Encode a single-question DNS PTR query (wire format). `mdns_qu` sets the top
/// bit of QCLASS (the mDNS "unicast response requested" QU bit).
pub fn build_ptr_query(txid: u16, qname: &str, mdns_qu: bool) -> Vec<u8> {
    let mut p = Vec::with_capacity(qname.len() + 24);
    p.extend_from_slice(&txid.to_be_bytes()); // ID
    p.extend_from_slice(&[0x00, 0x00]); // flags (standard query)
    p.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    p.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
    p.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    p.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
    for label in qname.split('.') {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0x00); // root label
    p.extend_from_slice(&[0x00, 0x0C]); // QTYPE = PTR (12)
    let qclass: u16 = if mdns_qu { 0x8001 } else { 0x0001 }; // IN, QU bit for mDNS
    p.extend_from_slice(&qclass.to_be_bytes());
    p
}

/// Parse a DNS response and return the target of the first PTR answer, if any.
/// Handles name compression with a bounded jump count. Pure/unit-tested.
pub fn parse_ptr_response(buf: &[u8]) -> Option<String> {
    if buf.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    if ancount == 0 {
        return None;
    }
    // Skip the question section.
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_name(buf, pos)?;
        pos = pos.checked_add(4)?; // QTYPE + QCLASS
    }
    // Walk answers; return the first PTR target.
    for _ in 0..ancount {
        pos = skip_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlength = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        let rdata = pos + 10;
        if rtype == 12 {
            return read_name(buf, rdata);
        }
        pos = rdata.checked_add(rdlength)?;
    }
    None
}

/// Read a (possibly compressed) DNS name starting at `pos` into a dotted string.
fn read_name(buf: &[u8], mut pos: usize) -> Option<String> {
    let mut out = String::new();
    let mut jumps = 0;
    loop {
        let len = *buf.get(pos)?;
        if len & 0xC0 == 0xC0 {
            let ptr = (((len & 0x3F) as usize) << 8) | (*buf.get(pos + 1)? as usize);
            pos = ptr;
            jumps += 1;
            if jumps > 20 {
                return None; // compression loop guard
            }
            continue;
        }
        if len == 0 {
            break;
        }
        let start = pos + 1;
        let end = start + len as usize;
        if end > buf.len() {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&String::from_utf8_lossy(&buf[start..end]));
        pos = end;
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Skip over a (possibly compressed) DNS name; return the offset just past it.
fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)?;
        if len & 0xC0 == 0xC0 {
            return Some(pos + 2); // a compression pointer terminates the name
        }
        if len == 0 {
            return Some(pos + 1);
        }
        pos += 1 + len as usize;
    }
}

/// Extract the host from `nslookup <ip>` output: the value after the LAST "Name:"
/// line (reverse lookups print the resolved name there). None if not found.
pub fn parse_nslookup_name(output: &str) -> Option<String> {
    let mut found = None;
    for line in output.lines() {
        if let Some(rest) = line.trim().strip_prefix("Name:") {
            let name = rest.trim();
            if !name.is_empty() {
                found = Some(name.to_owned());
            }
        }
    }
    found
}

/// Normalize a resolved name for display: trim a trailing dot and a `.local`
/// mDNS suffix; leave other domain suffixes intact.
pub fn clean_name(name: &str) -> String {
    let n = name.trim().trim_end_matches('.');
    n.strip_suffix(".local").unwrap_or(n).to_owned()
}

/// Parse `nbtstat -A <ip>` output for the workstation/computer name: the entry
/// in the "NetBIOS Remote Machine Name Table" with suffix `<00>` and type
/// `UNIQUE`. GROUP rows (domain/workgroup names) and the `__MSBROWSE__` special
/// name are skipped. Returns the first matching unique name, or `None`.
///
/// A representative table looks like:
/// ```text
///            NetBIOS Remote Machine Name Table
///
///        Name               Type         Status
///     ---------------------------------------------
///     DESKTOP-ABC123 <00>  UNIQUE      Registered
///     WORKGROUP      <00>  GROUP       Registered
///     DESKTOP-ABC123 <20>  UNIQUE      Registered
///     ..__MSBROWSE__.<01>  GROUP       Registered
/// ```
pub fn parse_nbtstat_name(output: &str) -> Option<String> {
    for line in output.lines() {
        // The suffix marker "<00>" delimits the name from Type/Status; only the
        // <00> UNIQUE row is the machine (workstation) name.
        let Some(marker) = line.find("<00>") else {
            continue;
        };
        let name = line[..marker].trim();
        let rest = line[marker + "<00>".len()..].trim();
        // Type is the first token after the suffix; require UNIQUE (skip GROUP).
        if !rest
            .split_whitespace()
            .next()
            .is_some_and(|t| t.eq_ignore_ascii_case("UNIQUE"))
        {
            continue;
        }
        if name.is_empty() || name.contains("__MSBROWSE__") {
            continue;
        }
        return Some(name.to_owned());
    }
    None
}

// --- OUI vendor lookup -----------------------------------------------------

/// The full IEEE OUI registry, embedded in the binary by the `mac_oui` crate's
/// `with-db` feature (`include_str!` of a ~6 MB CSV — no network at scan time).
/// Parsing the CSV into the range map is non-trivial, so it is built exactly
/// once behind a `OnceLock`. `None` while (re)building or if the DB fails to
/// parse — callers then render "unknown vendor", never blocking on the DB.
static OUI_DB: std::sync::OnceLock<Option<mac_oui::Oui>> = std::sync::OnceLock::new();

fn oui_db() -> Option<&'static mac_oui::Oui> {
    OUI_DB.get_or_init(|| mac_oui::Oui::default().ok()).as_ref()
}

/// A MAC is locally administered (randomized/private, per IEEE 802) when bit
/// `0x02` of the first octet is set — i.e. the second hex nibble is one of
/// 2/6/A/E. These carry no manufacturer OUI, so we must not look them up.
/// Expects a normalized lowercase-colon MAC (`aa:bb:cc:dd:ee:ff`).
pub fn is_locally_administered(mac: &str) -> bool {
    mac.get(0..2)
        .and_then(|octet| u8::from_str_radix(octet, 16).ok())
        .map(|b| b & 0x02 != 0)
        .unwrap_or(false)
}

/// Resolve the vendor for a normalized (lowercase colon) MAC via the full IEEE
/// OUI registry. Locally-administered/randomized MACs have no manufacturer, so
/// they short-circuit to `Some("Randomized (private)")`. A real OUI that isn't
/// in the registry returns `None` (renders as "unknown vendor").
pub fn vendor_for_mac(mac: &str) -> Option<String> {
    if is_locally_administered(mac) {
        return Some("Randomized (private)".to_owned());
    }
    let entry = oui_db()?.lookup_by_mac(mac).ok()??;
    let name = entry.company_name.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

// --- Parsers (pure, unit-tested) -------------------------------------------

/// Parse `ipconfig` output and choose which adapter's subnet to sweep.
///
/// A machine often has several adapters (Wi-Fi, Ethernet, plus virtual ones from
/// WSL/`vEthernet`, VirtualBox/VMware host-only, Docker, Hyper-V, VPN/TAP). The old
/// logic took the FIRST adapter with an IPv4 + mask, so the subnet actually scanned
/// depended on `ipconfig`'s enumeration order — which shifts as VPN/WSL/VMs come and
/// go. That made discovery "work sometimes": on some runs it scanned the real LAN,
/// on others an empty virtual subnet.
///
/// We instead rank adapters that expose an IPv4 + subnet mask (labels vary by OS
/// locale/version; we match on English substrings as before):
///   1. has a Default Gateway AND a non-virtual name — the real LAN NIC
///   2. has a Default Gateway                        — e.g. an active VPN
///   3. non-virtual, no gateway                      — isolated switch / no route
///   4. anything with an IPv4 + mask                 — last-resort fallback
/// APIPA (169.254.x.x) and loopback IPv4s are ignored entirely.
pub fn parse_ipv4_and_mask(
    output: &str,
) -> Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)> {
    select_adapter(&parse_adapters(output))
}

/// One adapter's relevant fields, parsed from a single `ipconfig` block.
struct Adapter {
    /// Header line, lowercased (e.g. "ethernet adapter vethernet (wsl)").
    name: String,
    ip: Option<std::net::Ipv4Addr>,
    mask: Option<std::net::Ipv4Addr>,
    /// A non-empty Default Gateway — the strongest signal that this adapter is on a
    /// routed network rather than a host-only virtual one.
    has_gateway: bool,
}

/// Substrings that mark a non-physical adapter we should not sweep, matched against
/// the lowercased adapter header. Real LAN NICs ("Ethernet", "Wi-Fi") match none.
const VIRTUAL_ADAPTER_HINTS: &[&str] = &[
    "vethernet", // WSL / Hyper-V / Docker Desktop
    "hyper-v",
    "virtualbox",
    "vmware",
    "docker",
    "loopback",
    "wi-fi direct",
    "wifi direct",
    "bluetooth",
    "tunnel",
    "tap-windows",
    "tailscale",
    "zerotier",
];

fn is_virtual_adapter(name: &str) -> bool {
    VIRTUAL_ADAPTER_HINTS.iter().any(|h| name.contains(h))
}

/// Split `ipconfig` output into per-adapter records. An adapter header is a
/// non-indented line ending in ':'; the field lines beneath it are indented.
fn parse_adapters(output: &str) -> Vec<Adapter> {
    let mut adapters: Vec<Adapter> = Vec::new();
    let mut cur: Option<Adapter> = None;

    for line in output.lines() {
        let is_header = !line.is_empty()
            && !line.starts_with([' ', '\t'])
            && line.trim_end().ends_with(':');
        if is_header {
            if let Some(a) = cur.take() {
                adapters.push(a);
            }
            cur = Some(Adapter {
                name: line.trim().trim_end_matches(':').trim().to_ascii_lowercase(),
                ip: None,
                mask: None,
                has_gateway: false,
            });
            continue;
        }

        let Some(a) = cur.as_mut() else { continue };
        let lower = line.to_ascii_lowercase();
        if lower.contains("ipv4 address") || lower.contains("ip address") {
            if let Some(ip) = value_after_colon(line).and_then(parse_ipv4) {
                // Ignore APIPA/link-local + loopback; leave `ip` unset for those so
                // a disconnected/virtual adapter with only an APIPA address can't be
                // selected.
                if !ip.is_loopback() && !ip.is_link_local() {
                    a.ip = Some(ip);
                }
            }
        } else if lower.contains("subnet mask") {
            a.mask = value_after_colon(line).and_then(parse_ipv4);
        } else if lower.contains("default gateway") {
            // A non-empty value (IPv4 or IPv6) means the adapter has a route.
            if value_after_colon(line).is_some() {
                a.has_gateway = true;
            }
        }
    }
    if let Some(a) = cur.take() {
        adapters.push(a);
    }
    adapters
}

/// Pick the best adapter to sweep — see `parse_ipv4_and_mask` for the ranking.
fn select_adapter(adapters: &[Adapter]) -> Option<(std::net::Ipv4Addr, std::net::Ipv4Addr)> {
    let candidates: Vec<&Adapter> = adapters
        .iter()
        .filter(|a| a.ip.is_some() && a.mask.is_some())
        .collect();

    let chosen = candidates
        .iter()
        .copied()
        .find(|a| a.has_gateway && !is_virtual_adapter(&a.name))
        .or_else(|| candidates.iter().copied().find(|a| a.has_gateway))
        .or_else(|| candidates.iter().copied().find(|a| !is_virtual_adapter(&a.name)))
        .or_else(|| candidates.first().copied())?;

    Some((chosen.ip.unwrap(), chosen.mask.unwrap()))
}

/// Grab the text after the last ':' on a line and trim it. `ipconfig` uses
/// ". . . : value"; the dotted leader has no ':' so rsplit is safe.
fn value_after_colon(line: &str) -> Option<&str> {
    let v = line.rsplit_once(':')?.1.trim();
    (!v.is_empty()).then_some(v)
}

/// Parse a dotted IPv4, tolerating a trailing "(Preferred)" tag that `ipconfig`
/// appends (with no separating space, e.g. "192.168.1.42(Preferred)").
fn parse_ipv4(s: &str) -> Option<std::net::Ipv4Addr> {
    let token = s.split_whitespace().next()?;
    // Drop any "(Preferred)"/"(Duplicate)" suffix.
    let token = token.split('(').next()?;
    token.parse().ok()
}

/// Parse `arp -a` output into (ip, mac) pairs for DYNAMIC entries only, with the
/// MAC normalized to lowercase colon form (aa:bb:cc:dd:ee:ff). Pure — driven from
/// captured fixtures. Static/invalid/multicast rows are skipped.
///
/// The Windows layout is:
///   Interface: 192.168.1.42 --- 0xb
///     Internet Address      Physical Address      Type
///     192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
///     224.0.0.22            01-00-5e-00-00-16     static
pub fn parse_arp(output: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }
        // Row shape: <ip> <mac> <type>. Skip headers ("Internet Address …") and
        // the "Interface:" lines, which won't parse as an IPv4 in slot 0.
        let ip = tokens[0];
        if ip.parse::<std::net::Ipv4Addr>().is_err() {
            continue;
        }
        // Only dynamic entries — static rows are gateways/multicast plumbing.
        if !tokens[2].eq_ignore_ascii_case("dynamic") {
            continue;
        }
        if let Some(mac) = normalize_mac(tokens[1]) {
            out.push((ip.to_owned(), mac));
        }
    }
    out
}

/// Parse this computer's adapter MACs, normalized to lowercase colon form, once
/// each. Pure — driven from captured fixtures. One adapter per line, MAC first,
/// in either layout: `Get-NetAdapter`'s bare MacAddress, or `getmac /fo csv /nh`,
/// whose adapters without one ("N/A", "Disabled") are skipped:
///   00-15-5D-28-02-00
///   "AA-BB-CC-DD-EE-FF","\Device\Tcpip_{…}"
///   "00-15-5D-01-02-03","Media disconnected"
pub fn parse_adapter_macs(output: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in output.lines() {
        let first = line.split(',').next().unwrap_or("").trim().trim_matches('"');
        if let Some(mac) = normalize_mac(first) {
            if !out.contains(&mac) {
                out.push(mac);
            }
        }
    }
    out
}

/// Normalize a Windows-style "aa-bb-cc-dd-ee-ff" MAC to lowercase colon form.
/// Rejects anything that isn't 6 hex octets (e.g. incomplete/"-" entries).
fn normalize_mac(raw: &str) -> Option<String> {
    let parts: Vec<&str> = raw.split(['-', ':']).collect();
    if parts.len() != 6 {
        return None;
    }
    for p in &parts {
        if p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    Some(parts.join(":").to_ascii_lowercase())
}
