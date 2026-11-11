// Wi-Fi collector (WP-60) — security of the CURRENTLY associated wireless
// network (authentication/cipher) from `netsh wlan show interfaces`. Facts only;
// the WIFI-001 rule decides that open/WEP/WPA-TKIP is weak. No scan of nearby
// networks, no speed test. The SSID is not collected (it can identify a person).
//
// Localization note: netsh's field LABELS are translated (French "Authentification",
// "Chiffrement", …), but the VALUE tokens (WPA2-Personal/CCMP/TKIP/…) are protocol
// names and are not localized. So the parse matches a field's WHOLE value against a
// known set of auth/cipher tokens, ignoring the label entirely — which also means
// SSIDs, profile names and adapter descriptions can never be mistaken for security.

use async_trait::async_trait;
use hbb_common::tokio;

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;
use crate::assessment::facts::{WifiInformation, WifiSecurity};

pub struct WifiCollector;

#[async_trait]
impl Collector for WifiCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::Wifi,
            name: "Wi-Fi Security",
            category: Category::Network,
            version: 1,
            dependencies: &[],
            requires_elevation: false, // `netsh wlan show interfaces` works unelevated
            est_ms: 150,
            parallel_safe: true,
        }
    }

    async fn collect(&self, _ctx: &CollectorContext) -> CollectorOutput {
        tokio::task::spawn_blocking(collect_blocking)
            .await
            .unwrap_or_else(|_| CollectorOutput::Failed(CollectorError::unexpected("wifi collector task panicked")))
    }
}

/// Authentication family, from an exact netsh "Authentication" value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthKind {
    /// Open-system or shared-key auth — the actual security is decided by the
    /// cipher (open vs WEP vs OWE/Enhanced Open).
    OpenSystem,
    Wpa,
    Wpa2,
    Wpa3,
}

/// Classify a field value as a Wi-Fi authentication, matching the WHOLE trimmed
/// value against the exact protocol names netsh emits. Returns None for anything
/// else — SSIDs, profile names, adapter descriptions.
///
/// netsh localizes the authentication value (unlike the cipher names), so the
/// French forms are included too. These are not what makes an open French network
/// detected, though — `connected` falls back to the SSID line, so an unrecognized
/// auth on a connected network still classifies as Open.
fn auth_kind(value: &str) -> Option<AuthKind> {
    // Unicode uppercase (not ASCII) so accented values fold correctly, e.g. the
    // French "Partagé" → "PARTAGÉ".
    match value.trim().to_uppercase().as_str() {
        "OPEN" | "SHARED" | "OUVRIR" | "OUVERT" | "PARTAGÉ" => Some(AuthKind::OpenSystem),
        "WPA-PERSONAL" | "WPA-ENTERPRISE" | "WPA-PERSONNEL" | "WPA-ENTREPRISE" => Some(AuthKind::Wpa),
        "WPA2-PERSONAL" | "WPA2-ENTERPRISE" | "WPA2-PERSONNEL" | "WPA2-ENTREPRISE" => {
            Some(AuthKind::Wpa2)
        }
        "WPA3-PERSONAL" | "WPA3-ENTERPRISE" | "WPA3-ENTERPRISE 192-BIT" | "WPA3-SAE"
        | "WPA3-PERSONNEL" | "WPA3-ENTREPRISE" => Some(AuthKind::Wpa3),
        _ => None,
    }
}

/// Normalized cipher token from an exact netsh "Cipher" value, or None if the
/// value is not a cipher name. The cipher names (CCMP/TKIP/GCMP/WEP) are not
/// localized; only the "none" value is (French "Aucun"/"Aucune").
fn cipher_norm(value: &str) -> Option<&'static str> {
    match value.trim().to_uppercase().as_str() {
        "NONE" | "AUCUN" | "AUCUNE" => Some("NONE"),
        "WEP" | "WEP-40" | "WEP-104" => Some("WEP"),
        "TKIP" => Some("TKIP"),
        "CCMP" | "CCMP-256" => Some("CCMP"),
        "GCMP" | "GCMP-128" | "GCMP-256" => Some("GCMP"),
        _ => None,
    }
}

/// True if the output has a non-empty `SSID` value — the label is an acronym
/// (stable across locales) and matched exactly so "AP BSSID" isn't caught. Used
/// only to decide `connected`; the name itself is never stored.
/// The current network's SSID value (the "SSID" label is a stable acronym, matched
/// exactly so "AP BSSID" isn't caught). Used only to exclude the network-name lines
/// from auth/cipher matching and to decide `connected`; the name is never stored.
fn ssid_value(out: &str) -> Option<&str> {
    out.lines().find_map(|line| {
        let (label, value) = line.split_once(':')?;
        let value = value.trim();
        (label.trim() == "SSID" && !value.is_empty()).then_some(value)
    })
}

/// Parse `netsh wlan show interfaces` output into the current Wi-Fi facts. Pure →
/// unit-testable on any OS.
///
/// Each line's whole value (after the first `:`) is matched against the known
/// auth/cipher tokens; the label is ignored and only exact protocol names count,
/// so SSIDs / profile names / adapter descriptions can't drive classification.
///
/// `connected` comes from the SSID line (locale-stable label), with the auth/cipher
/// match as a fallback for a hidden SSID. So a connected network whose auth is in
/// a language we don't list (e.g. French "Ouvrir") still classifies: no recognized
/// auth and no/`None` cipher → Open, in any language. A disconnected interface or
/// no interface has no SSID and no auth/cipher → `connected = false`, never
/// "insecure".
pub fn parse_wifi(out: &str) -> WifiInformation {
    // The SSID / Profile lines echo the network name; skip any line whose value is
    // the SSID so a network literally named after an auth token (e.g. "Open",
    // "Ouvrir", "Partagé") can't be matched as the authentication. The SSID line
    // also precedes the Authentication line, so without this it would win.
    let ssid = ssid_value(out);
    let mut auth: Option<AuthKind> = None;
    let mut cipher: Option<&'static str> = None;
    for line in out.lines() {
        let Some((_, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() || Some(value) == ssid {
            continue;
        }
        if auth.is_none() {
            if let Some(a) = auth_kind(value) {
                auth = Some(a);
                continue;
            }
        }
        if cipher.is_none() {
            cipher = cipher_norm(value);
        }
    }

    if ssid.is_none() && auth.is_none() && cipher.is_none() {
        return WifiInformation::default(); // disconnected / no wireless interface
    }

    let strong_cipher = matches!(cipher, Some("CCMP") | Some("GCMP"));
    let security = match auth {
        Some(AuthKind::Wpa3) => WifiSecurity::Wpa3,
        Some(AuthKind::Wpa2) => WifiSecurity::Wpa2,
        Some(AuthKind::Wpa) => WifiSecurity::Wpa,
        // Open-system auth (or only a cipher seen): the cipher decides.
        _ if cipher == Some("WEP") => WifiSecurity::Wep,
        // Encrypted (e.g. OWE / "Enhanced Open") but no WPA token → NOT open; left
        // Unknown so the rule stays silent rather than false-alarming.
        _ if strong_cipher => WifiSecurity::Unknown,
        // No cipher (or "None") → genuinely open.
        _ => WifiSecurity::Open,
    };

    let cipher = match cipher {
        Some("NONE") | None => (security == WifiSecurity::Open).then(|| "NONE".to_string()),
        Some(c) => Some(c.to_string()),
    };

    WifiInformation {
        connected: true,
        security: Some(security),
        cipher,
    }
}

#[cfg(windows)]
fn collect_blocking() -> CollectorOutput {
    use crate::assessment::platform::win;
    // netsh exits 0 with "There is no wireless interface on the system." when
    // there's no Wi-Fi; parse_wifi then reports connected = false (truly N/A).
    // But if netsh itself fails to run, that's unknown — fail the collector rather
    // than claim "not connected", so WIFI-001 can't false-negative on a weak network.
    match win::run("netsh", &["wlan", "show", "interfaces"]) {
        Some(out) => CollectorOutput::Facts(CollectorFacts::Wifi(parse_wifi(&out))),
        None => CollectorOutput::Failed(CollectorError::unexpected(
            "netsh wlan show interfaces did not run",
        )),
    }
}

#[cfg(not(windows))]
fn collect_blocking() -> CollectorOutput {
    CollectorOutput::Unsupported("Wi-Fi collector is Windows-only in V1".to_owned())
}
