//! Who must have signed the security agent's installer before the service runs it as
//! SYSTEM (Windows) or root (macOS) (WP-332).
//!
//! The platform's install reply gives the package URL and its SHA-256 together, so
//! the checksum only proves the download matches what the platform said. This check
//! doesn't trust the platform: the installer must also carry SentinelOne's own
//! signature.
//!
//! - **Windows:** SentinelOne signs with Microsoft Trusted Signing, like our own MSI.
//!   The service asks `WinVerifyTrust`, with every certificate of the chain checked
//!   for revocation online; one it can't check refuses the installer
//!   ([`trust_result`]). The chain must then match the pins
//!   ([`windows_chain_signature`]):
//!   - the leaf: its leaf certificate lasts three days, so the durable pin is the
//!     identity EKU Microsoft adds for SentinelOne's validated identity, plus the
//!     subject's common name;
//!   - the CA that issued it, by key identifier (`Microsoft ID Verified CS EOC CA 03`);
//!   - the root (`Microsoft Identity Verification Root Certificate Authority 2020`).
//!
//!   The platform's package URL must also be its own storage ([`package_url_allowed`]).
//! - **macOS:** `pkgutil --check-signature` must say the package is signed with a
//!   Developer ID Installer certificate (Apple-issued, chained to Apple's root) whose
//!   team ID is SentinelOne's.
//!
//! The values come from SentinelOne's real installers
//! (`SentinelOneInstaller_windows_64bit_v26_2_3_158.exe`,
//! `Sentinel-Release-26-2-2-9016_macos_v26_2_2_9016.pkg`). Each list takes several
//! values (comma-separated) so a change on SentinelOne's side can be rolled out
//! before the old value stops; a build can replace them (`WORKEDIN_S1_*`).

use crate::verify::{Signature, SignerPin};

/// The common name on SentinelOne's Windows code-signing certificate.
pub const S1_SIGNER: &str = "SentinelOne Inc.";

/// The Trusted Signing identity EKU Microsoft issued for SentinelOne's validated identity
/// (`1.3.6.1.4.1.311.97.<four numbers>`), on every certificate it signs with.
pub const S1_SIGNER_EKUS: &str = "1.3.6.1.4.1.311.97.618204708.483948636.724279613.482601088";

/// SentinelOne's Apple Developer ID team (`Developer ID Installer: Sentinel Labs Inc. (4AYE5J54KN)`).
pub const S1_TEAM_IDS: &str = "4AYE5J54KN";

/// The pin for SentinelOne's Windows installer. `thumbprints` may be empty: the
/// identity EKU is enough, and a thumbprint is only worth adding for a short rollover.
pub fn windows_pin(common_name: &str, thumbprints: &str, ekus: &str) -> SignerPin {
    SignerPin::new(common_name, thumbprints, ekus)
}

/// The team IDs a macOS package may be signed by: ten upper-case letters or digits each.
/// Anything else given is left out (so a typo pins nothing, rather than something wrong).
pub fn team_ids(list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|t| {
            t.len() == 10
                && t.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
        .map(str::to_string)
        .collect()
}

/// The only status `pkgutil` prints for a package signed with an Apple-issued
/// Developer ID certificate that chains to Apple's root.
const DEVELOPER_ID_STATUS: &str =
    "signed by a developer certificate issued by Apple for distribution";

/// What `pkgutil --check-signature <pkg>` says about the package, given its exit status
/// (`exited_ok`) and output. It's SentinelOne's when the status is Developer ID and the
/// leaf certificate (the first in the chain) is a `Developer ID Installer` certificate
/// whose name ends with one of the pinned team IDs in parentheses. Apple writes that
/// name, and the team ID is always its last part, so another developer can't end
/// theirs with SentinelOne's.
pub fn macos_signature(exited_ok: bool, output: &str, teams: &[String]) -> Signature {
    let status = output
        .lines()
        .find_map(|l| l.trim().strip_prefix("Status:"))
        .map(str::trim);
    let Some(status) = status else {
        return Signature::Unknown("pkgutil printed no status".to_string());
    };
    if status != DEVELOPER_ID_STATUS {
        return Signature::NotOurs(format!("signature status {status:?}"));
    }
    if !exited_ok {
        return Signature::Unknown(format!("pkgutil failed although it printed {status:?}"));
    }
    if teams.is_empty() {
        return Signature::Unknown("this build has no team ID pin".to_string());
    }
    // The chain is listed leaf first, right after "Certificate Chain:".
    let leaf = output
        .lines()
        .skip_while(|l| l.trim() != "Certificate Chain:")
        .find_map(|l| l.trim().strip_prefix("1. "))
        .map(str::trim);
    let Some(leaf) = leaf else {
        return Signature::Unknown("pkgutil printed no certificate chain".to_string());
    };
    let Some(name) = leaf.strip_prefix("Developer ID Installer: ") else {
        return Signature::NotOurs(format!(
            "signed by {leaf:?}, not a Developer ID Installer certificate"
        ));
    };
    let team = name
        .strip_suffix(')')
        .and_then(|n| n.rsplit_once(" ("))
        .map(|(_, t)| t);
    match team {
        Some(t) if teams.iter().any(|p| p == t) => Signature::Ours,
        _ => Signature::NotOurs(format!("signed by {leaf:?}")),
    }
}

// ----- Windows: WinVerifyTrust and the signer's chain (WP-332 follow-up) -------------
//
// The service asks Windows itself (`WinVerifyTrust`) rather than PowerShell, so it can
// require a revocation check of the whole chain, online. What Windows answers is
// mapped by [`trust_result`]; the chain it built is then compared with the pins by
// [`windows_chain_signature`].

/// The key identifier of the CA that issues SentinelOne's certificates: `Microsoft ID
/// Verified CS EOC CA 03` (valid until 2031). A key identifier, not a thumbprint, so a
/// re-issued certificate for the same CA key still passes.
pub const S1_ISSUER_KEY_IDS: &str = "6B5EA534C305C5624A215A8EAB736062D4AC6385";

/// The root the chain must end at: `Microsoft Identity Verification Root Certificate
/// Authority 2020` (SHA-1 thumbprint, valid until 2045).
pub const S1_ROOT_THUMBPRINTS: &str = "F40042E2E5F7E8EF8189FED15519AECE42C3BFA2";

/// Where the platform stores agent installers: its S3 buckets (the default one, the
/// production one, the demo one), in the region it uses.
pub const S1_PACKAGE_HOSTS: &str = "workedin.s3.ca-central-1.amazonaws.com,\
    workedin-production.s3.ca-central-1.amazonaws.com,\
    workedin-demo.s3.ca-central-1.amazonaws.com";

/// The folder the platform stores agent installers under, in each bucket.
pub const S1_PACKAGE_PATH: &str = "/security/agent-packages/";

// ----- The backup agent's installer (WP-517) -------------------------------------
//
// Acronis' Windows agent installer comes from its own data centre (no checksum from the
// platform), signed with an Extended Validation DigiCert certificate. It has no identity
// EKU, and Acronis signs with more than one certificate at a time (26.11.43564 and
// 26.11.43601 have different leaves with the same dates), so a thumbprint alone breaks
// at Acronis' next certificate (WP-517). The durable pin is the company itself: the
// leaf's name and its EV registration number (the subject's `serialNumber`, which
// DigiCert validated), issued by a pinned DigiCert CA under a pinned root. The known
// thumbprints are kept as an extra. A build can replace any list (`WORKEDIN_ACRONIS_*`).
// The data centre writes the client's settings into the signature's certificate table,
// outside what's signed, so the signature stays valid (checked on
// AcronisCyberProtect_AgentForWindows_web.exe 26.11.43564 and 26.11.43601 from
// ca02-cloud.acronis.com).

/// The common name on Acronis' code-signing certificate.
pub const ACRONIS_SIGNER: &str = "Acronis International GmbH";

/// Acronis' company registration number (Swiss UID), in its EV certificates' subject
/// (`serialNumber=CHE-113.666.835`, jurisdiction Schaffhausen, CH).
pub const ACRONIS_REGISTRATIONS: &str = "CHE-113.666.835";

/// SHA-1 thumbprints of Acronis' known code-signing certificates (both 2026-01-28 to
/// 2029-01-21): an extra, not needed while the registration number is pinned.
pub const ACRONIS_SIGNER_THUMBPRINTS: &str = "F8E5F0C01461B5802CA1C3E5439ED473C7BB30A7,\
    DD7D28CECFE09359EB635248D52A6A53C050767E";

/// The CAs that may issue it, by key identifier (comma-separated, so a CA change can be
/// listed before Acronis signs with it): `DigiCert Trusted G4 Code Signing RSA4096
/// SHA256 2021 CA1` (valid until 2036), the one on both known installers.
pub const ACRONIS_ISSUER_KEY_IDS: &str = "BC6B22659D8C68E6E61E05F1D87225D4B8E048C0";

/// The roots the chain may end at (SHA-1 thumbprints): `DigiCert Trusted Root G4`, and
/// `DigiCert Assured ID Root CA`, which cross-signs G4. The installer carries only the
/// leaf and its CA, so Windows picks the path above the CA itself, and a computer that
/// trusts both may end at either (WP-517: a test PC with G4 in its root store built the
/// chain through the cross-certificate). Either way the chain goes through the pinned
/// CA, whose key only DigiCert can certify.
pub const ACRONIS_ROOT_THUMBPRINTS: &str = "DDFB16CD4931C973A2037D3FC83A4D7D775D05E4,\
    0563B8630D62D75ABBC8AB1E4BDFB5A899B24D43";

/// The data centres a client's backup account may be on (Workedin's is in Canada).
pub const ACRONIS_HOSTS: &str = "ca02-cloud.acronis.com";

/// Where a data centre serves its versioned agent installers.
pub const ACRONIS_INSTALLER_PATH: &str = "/download/u/baas/";

// WinVerifyTrust results (HRESULTs) that say something about the file.
const CERT_E_REVOKED: u32 = 0x800B_010C;
const CRYPT_E_REVOKED: u32 = 0x8009_2010;
const CRYPT_E_NO_REVOCATION_CHECK: u32 = 0x8009_2012;
const CRYPT_E_REVOCATION_OFFLINE: u32 = 0x8009_2013;
const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;
const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;
const CERT_E_CHAINING: u32 = 0x800B_010A;
const CERT_E_EXPIRED: u32 = 0x800B_0101;
const CERT_E_WRONG_USAGE: u32 = 0x800B_0110;
const CERT_E_UNTRUSTEDTESTROOT: u32 = 0x800B_010D;
const TRUST_E_CERT_SIGNATURE: u32 = 0x8009_6004;
const TRUST_E_SUBJECT_NOT_TRUSTED: u32 = 0x800B_0004;

/// What `WinVerifyTrust` returned, as a verdict. `None` is a valid signature (the chain
/// still has to match the pins). Whatever isn't valid refuses the installer; a result
/// that only says Windows couldn't decide, such as a revocation server it couldn't
/// reach, is `Unknown` rather than `NotOurs`.
pub fn trust_result(hresult: i32) -> Option<Signature> {
    let code = hresult as u32;
    match code {
        0 => None,
        CERT_E_REVOKED | CRYPT_E_REVOKED => Some(Signature::NotOurs(format!(
            "a certificate in its chain is revoked ({code:#010X})"
        ))),
        CRYPT_E_NO_REVOCATION_CHECK | CRYPT_E_REVOCATION_OFFLINE => Some(Signature::Unknown(
            format!("whether its certificates are revoked couldn't be checked ({code:#010X})"),
        )),
        TRUST_E_NOSIGNATURE
        | TRUST_E_BAD_DIGEST
        | TRUST_E_EXPLICIT_DISTRUST
        | CERT_E_UNTRUSTEDROOT
        | CERT_E_CHAINING
        | CERT_E_EXPIRED
        | CERT_E_WRONG_USAGE
        | CERT_E_UNTRUSTEDTESTROOT
        | TRUST_E_CERT_SIGNATURE
        | TRUST_E_SUBJECT_NOT_TRUSTED => Some(Signature::NotOurs(format!(
            "not validly signed ({code:#010X})"
        ))),
        _ => Some(Signature::Unknown(format!(
            "Windows couldn't verify the signature ({code:#010X})"
        ))),
    }
}

/// One certificate of the chain Windows built for the signer, as read from it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainCert {
    /// The subject's common name.
    pub common_name: String,
    /// SHA-1 thumbprint, upper-case hex.
    pub thumbprint: String,
    /// The subject key identifier, upper-case hex.
    pub key_id: String,
    /// Its EKUs (only read for the leaf).
    pub ekus: Vec<String>,
    /// The subject's `serialNumber` attribute, an EV certificate's company registration
    /// number (only read for the leaf; empty when it has none).
    pub registration: String,
}

/// The CAs SentinelOne's chain must go through.
#[derive(Debug, Clone, Default)]
pub struct IssuerPin {
    /// Key identifiers the leaf's issuing CA may have.
    pub key_ids: Vec<String>,
    /// Thumbprints the chain's root may have.
    pub roots: Vec<String>,
    /// Values given that can't be a key identifier or a thumbprint, so were left out.
    pub refused: Vec<String>,
}

fn hex_list(list: &str, refused: &mut Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for v in list.split(',').map(str::trim).filter(|v| !v.is_empty()) {
        if matches!(v.len(), 40 | 64) && v.bytes().all(|b| b.is_ascii_hexdigit()) {
            out.push(v.to_ascii_uppercase());
        } else {
            refused.push(v.to_string());
        }
    }
    out
}

impl IssuerPin {
    pub fn new(key_ids: &str, roots: &str) -> IssuerPin {
        let mut refused = Vec::new();
        let key_ids = hex_list(key_ids, &mut refused);
        let roots = hex_list(roots, &mut refused);
        IssuerPin {
            key_ids,
            roots,
            refused,
        }
    }

    pub fn is_set(&self) -> bool {
        !self.key_ids.is_empty() && !self.roots.is_empty()
    }
}

/// Whether the chain Windows built for a validly signed file (leaf first, root last) is
/// the pinned publisher's: the leaf is named as pinned and carries a pinned thumbprint,
/// identity EKU or EV registration number, it was issued by a pinned CA, and the chain
/// ends at a pinned root.
pub fn windows_chain_signature(
    chain: &[ChainCert],
    signer: &SignerPin,
    issuer: &IssuerPin,
) -> Signature {
    if !signer.is_set() || !issuer.is_set() {
        return Signature::Unknown("this build has no signer pin".to_string());
    }
    let [leaf, ca, .., root] = chain else {
        return match chain {
            [_, _] => Signature::NotOurs("its chain stops at the issuing CA".to_string()),
            _ => Signature::Unknown(format!("a chain of {} certificate(s)", chain.len())),
        };
    };
    if leaf.common_name != signer.common_name {
        return Signature::NotOurs(format!("signed by {:?}", leaf.common_name));
    }
    let leaf_pinned = signer.thumbprints.iter().any(|t| *t == leaf.thumbprint)
        || leaf.ekus.iter().any(|e| signer.ekus.contains(e))
        || (!leaf.registration.is_empty() && signer.registrations.contains(&leaf.registration));
    if !leaf_pinned {
        return Signature::NotOurs(format!(
            "{:?} (thumbprint {}, registration {:?}) without a pinned thumbprint, identity EKU \
             or registration number",
            leaf.common_name, leaf.thumbprint, leaf.registration
        ));
    }
    if !issuer.key_ids.contains(&ca.key_id) {
        return Signature::NotOurs(format!(
            "issued by {:?} (key {}), not a pinned CA",
            ca.common_name, ca.key_id
        ));
    }
    if !issuer.roots.contains(&root.thumbprint) {
        return Signature::NotOurs(format!(
            "chained to {:?} ({}), not the pinned root",
            root.common_name, root.thumbprint
        ));
    }
    Signature::Ours
}

/// Whether the platform's package URL may be downloaded: `https`, on one of `hosts`
/// (exactly, port 443 or none, no user info), under `path`. The checksum and the
/// signature are checked anyway; this keeps the service from fetching anything else.
pub fn package_url_allowed(url: &str, hosts: &str, path: &str) -> bool {
    let Some(rest) = url
        .get(..8)
        .filter(|s| s.eq_ignore_ascii_case("https://"))
        .map(|_| &url[8..])
    else {
        return false;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host = authority.strip_suffix(":443").unwrap_or(authority);
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && hosts
            .split(',')
            .map(str::trim)
            .any(|h| !h.is_empty() && h.eq_ignore_ascii_case(host));
    // Only the path counts (the query carries the signature, percent-encoded); a path
    // that could climb out of the folder once decoded is refused.
    let file = tail
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    host_ok
        && file.starts_with(path)
        && !["..", "\\", "%2e", "%5c", "%2f"]
            .iter()
            .any(|bad| file.contains(bad))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `pkgutil --check-signature` on SentinelOne's real macOS package (v26.2.2.9016).
    const S1_PKG: &str = r#"Package "SentinelOne.pkg":
   Status: signed by a developer certificate issued by Apple for distribution
   Notarization: trusted by the Apple notary service
   Signed with a trusted timestamp on: 2026-10-13 15:54:13 +0000
   Certificate Chain:
    1. Developer ID Installer: Sentinel Labs Inc. (4AYE5J54KN)
       Expires: 2029-09-10 12:53:14 +0000
       SHA256 Fingerprint:
           C4 C6 50 51 CA 9D 46 6E 04 AD 39 D8 5D 9E 9E 3F 6C 58 6B 3C B4 13
           6B 30 04 D4 8A 85 B6 B9 E7 C0
       ------------------------------------------------------------------------
    2. Developer ID Certification Authority
       Expires: 2031-09-17 00:00:00 +0000
       SHA256 Fingerprint:
           F1 6C D3 C5 4C 7F 83 CE A4 BF 1A 3E 6A 08 19 C8 AA A8 E4 A1 52 8F
           D1 44 71 5F 35 06 43 D2 DF 3A
       ------------------------------------------------------------------------
    3. Apple Root CA
       Expires: 2035-02-09 21:40:36 +0000
       SHA256 Fingerprint:
           B0 B1 73 0E CB C7 FF 45 05 14 2C 49 F1 29 5E 6E DA 6B CA ED 7E 2C
           68 C5 BE 91 B5 A1 10 01 F0 24
"#;

    /// The same check on another vendor's genuine, notarized package.
    const OTHER_VENDOR_PKG: &str = r#"Package "SentinelOne.pkg":
   Status: signed by a developer certificate issued by Apple for distribution
   Notarization: trusted by the Apple notary service
   Signed with a trusted timestamp on: 2026-09-17 15:06:40 +0000
   Certificate Chain:
    1. Developer ID Installer: Microsoft Corporation (UBF8T346G9)
       Expires: 2027-02-01 22:12:15 +0000
    2. Developer ID Certification Authority
    3. Apple Root CA
"#;

    /// `pkgutil --check-signature` on an unsigned package (exit status 1).
    const UNSIGNED_PKG: &str = "Package \"SentinelOne.pkg\":\n   Status: no signature\n";

    fn teams() -> Vec<String> {
        team_ids(S1_TEAM_IDS)
    }

    #[test]
    fn sentinelones_real_package_passes() {
        assert_eq!(macos_signature(true, S1_PKG, &teams()), Signature::Ours);
        // A second team pinned for a rollover doesn't stop the first.
        assert_eq!(
            macos_signature(true, S1_PKG, &team_ids("ABCDE12345, 4AYE5J54KN")),
            Signature::Ours
        );
    }

    #[test]
    fn another_team_or_an_unsigned_package_is_refused() {
        assert!(matches!(
            macos_signature(true, OTHER_VENDOR_PKG, &teams()),
            Signature::NotOurs(_)
        ));
        assert!(matches!(
            macos_signature(false, UNSIGNED_PKG, &teams()),
            Signature::NotOurs(_)
        ));
        // SentinelOne's package, but this build pins another team: refused.
        assert!(matches!(
            macos_signature(true, S1_PKG, &team_ids("ABCDE12345")),
            Signature::NotOurs(_)
        ));
    }

    #[test]
    fn a_name_that_only_contains_the_team_id_is_refused() {
        // Apple ends every name with the developer's own team ID; whatever comes before
        // it was chosen by the developer.
        let fake = S1_PKG.replace(
            "Developer ID Installer: Sentinel Labs Inc. (4AYE5J54KN)",
            "Developer ID Installer: Sentinel Labs Inc. (4AYE5J54KN) (ZZZZZ99999)",
        );
        assert!(matches!(
            macos_signature(true, &fake, &teams()),
            Signature::NotOurs(_)
        ));
        // An application certificate (not an installer one) with the right team.
        let app = S1_PKG.replace("Developer ID Installer:", "Developer ID Application:");
        assert!(matches!(
            macos_signature(true, &app, &teams()),
            Signature::NotOurs(_)
        ));
    }

    #[test]
    fn a_status_other_than_developer_id_is_refused() {
        for status in [
            "signed by a certificate that has since expired",
            "signed by untrusted certificate",
            "signed Apple Software",
            "signed by a certificate trusted by macOS",
        ] {
            let out = S1_PKG.replace(DEVELOPER_ID_STATUS, status);
            assert!(
                matches!(macos_signature(true, &out, &teams()), Signature::NotOurs(_)),
                "{status}"
            );
        }
    }

    #[test]
    fn what_couldnt_be_checked_is_unknown() {
        assert!(matches!(
            macos_signature(false, "", &teams()),
            Signature::Unknown(_)
        ));
        assert!(matches!(
            macos_signature(false, "Could not open package: x", &teams()),
            Signature::Unknown(_)
        ));
        assert!(matches!(
            macos_signature(false, S1_PKG, &teams()),
            Signature::Unknown(_)
        ));
        assert!(matches!(
            macos_signature(true, S1_PKG, &[]),
            Signature::Unknown(_)
        ));
        let no_chain = S1_PKG.split("   Certificate Chain:").next().unwrap();
        assert!(matches!(
            macos_signature(true, no_chain, &teams()),
            Signature::Unknown(_)
        ));
    }

    #[test]
    fn only_well_formed_team_ids_are_pinned() {
        assert_eq!(
            team_ids(" 4AYE5J54KN ,abcde12345, 4AYE5J54K, , ABCDE12345"),
            vec!["4AYE5J54KN", "ABCDE12345"]
        );
        assert!(team_ids("").is_empty());
    }

    // ----- Windows ------------------------------------------------------------------

    /// SentinelOne's real Windows installer (v26.2.3.158): its leaf certificate.
    const S1_THUMBPRINT: &str = "C203CB67914AEE215BEC18DDBCBE5B5BF0C518C6";
    const S1_EKUS: &str =
        "1.3.6.1.4.1.311.97.1.0;1.3.6.1.5.5.7.3.3;1.3.6.1.4.1.311.97.618204708.483948636.724279613.482601088";
    /// Every Trusted Signing certificate carries these, whoever it's for.
    const GENERIC: &str = "1.3.6.1.4.1.311.97.1.0;1.3.6.1.5.5.7.3.3";

    fn pin() -> SignerPin {
        windows_pin(S1_SIGNER, "", S1_SIGNER_EKUS)
    }

    #[test]
    fn the_baked_pin_is_a_real_pin() {
        let p = pin();
        assert!(p.is_set());
        assert!(p.refused.is_empty());
        assert_eq!(p.ekus.len(), 1);
    }

    // ----- Windows: the chain WinVerifyTrust built ---------------------------------

    fn cert(cn: &str, thumbprint: &str, key_id: &str, ekus: &str) -> ChainCert {
        ChainCert {
            common_name: cn.to_string(),
            thumbprint: thumbprint.to_string(),
            key_id: key_id.to_string(),
            ekus: ekus
                .split(';')
                .filter(|e| !e.is_empty())
                .map(str::to_string)
                .collect(),
            ..Default::default()
        }
    }

    /// SentinelOne's real chain (v26.2.3.158), leaf first.
    fn s1_chain() -> Vec<ChainCert> {
        vec![
            cert(
                "SentinelOne Inc.",
                S1_THUMBPRINT,
                "A5DE5F3BFFEB4D43D7A08B5AF1CFC9473E404A85",
                S1_EKUS,
            ),
            cert(
                "Microsoft ID Verified CS EOC CA 03",
                "C1E16A2011AA98EAA598F759A13BDA2E742D8881",
                "6B5EA534C305C5624A215A8EAB736062D4AC6385",
                "",
            ),
            cert(
                "Microsoft ID Verified Code Signing PCA 2021",
                "8E750F459DAF9A79D6370DB747AD2226866AD818",
                "D94129B00F0F636CEF69D7F5CD299EA4486A30E6",
                "",
            ),
            cert(
                "Microsoft Identity Verification Root Certificate Authority 2020",
                "F40042E2E5F7E8EF8189FED15519AECE42C3BFA2",
                "C87ED26A852A1BCA1998040727CF50104F68A8A2",
                "",
            ),
        ]
    }

    fn issuer() -> IssuerPin {
        IssuerPin::new(S1_ISSUER_KEY_IDS, S1_ROOT_THUMBPRINTS)
    }

    #[test]
    fn sentinelones_real_chain_passes() {
        assert!(issuer().is_set() && issuer().refused.is_empty());
        assert_eq!(
            windows_chain_signature(&s1_chain(), &pin(), &issuer()),
            Signature::Ours
        );
    }

    #[test]
    fn another_ca_or_root_is_refused() {
        // The same leaf from another Microsoft issuing CA (EOC CA 04, say).
        let mut other_ca = s1_chain();
        other_ca[1].key_id = "11".repeat(20);
        assert!(matches!(
            windows_chain_signature(&other_ca, &pin(), &issuer()),
            Signature::NotOurs(_)
        ));
        // A chain ending at another root, or one with no root above the CA.
        let mut other_root = s1_chain();
        other_root[3].thumbprint = "22".repeat(20);
        assert!(matches!(
            windows_chain_signature(&other_root, &pin(), &issuer()),
            Signature::NotOurs(_)
        ));
        let short = s1_chain()[..2].to_vec();
        assert!(matches!(
            windows_chain_signature(&short, &pin(), &issuer()),
            Signature::NotOurs(_)
        ));
        // The leaf alone says nothing.
        assert!(matches!(
            windows_chain_signature(&s1_chain()[..1], &pin(), &issuer()),
            Signature::Unknown(_)
        ));
    }

    #[test]
    fn another_leaf_is_refused_whatever_its_chain() {
        let mut generic = s1_chain();
        generic[0].ekus = GENERIC.split(';').map(str::to_string).collect();
        assert!(matches!(
            windows_chain_signature(&generic, &pin(), &issuer()),
            Signature::NotOurs(_)
        ));
        // Another publisher's valid Trusted Signing certificate (ours, here), same CAs.
        let mut ours = s1_chain();
        ours[0].common_name = "Workedin Entreprise Inc".to_string();
        ours[0]
            .ekus
            .push("1.3.6.1.4.1.311.97.990309390.766961637.194916062.941502583".into());
        assert!(matches!(
            windows_chain_signature(&ours, &pin(), &issuer()),
            Signature::NotOurs(_)
        ));
        // SentinelOne's identity EKU under another name can't happen, but is refused anyway.
        let mut renamed = s1_chain();
        renamed[0].common_name = "SentinelOne Inc. Evil".to_string();
        assert!(matches!(
            windows_chain_signature(&renamed, &pin(), &issuer()),
            Signature::NotOurs(_)
        ));
    }

    #[test]
    fn without_every_pin_nothing_passes() {
        for issuer in [
            IssuerPin::new("", S1_ROOT_THUMBPRINTS),
            IssuerPin::new(S1_ISSUER_KEY_IDS, ""),
        ] {
            assert!(matches!(
                windows_chain_signature(&s1_chain(), &pin(), &issuer),
                Signature::Unknown(_)
            ));
        }
        let bad = IssuerPin::new("EOC CA 03", S1_ROOT_THUMBPRINTS);
        assert_eq!(bad.refused, vec!["EOC CA 03".to_string()]);
        assert!(!bad.is_set());
    }

    #[test]
    fn revocation_that_cant_be_checked_refuses_the_installer() {
        assert_eq!(trust_result(0), None);
        // Revoked: not SentinelOne's (any more).
        for revoked in [0x800B_010Cu32, 0x8009_2010] {
            assert!(matches!(
                trust_result(revoked as i32),
                Some(Signature::NotOurs(_))
            ));
        }
        // Offline, or no revocation information: refused too, as couldn't-check.
        for offline in [0x8009_2013u32, 0x8009_2012] {
            assert!(matches!(
                trust_result(offline as i32),
                Some(Signature::Unknown(_))
            ));
        }
        // Unsigned, tampered with, untrusted root.
        for bad in [0x800B_0100u32, 0x8009_6010, 0x800B_0109] {
            assert!(matches!(
                trust_result(bad as i32),
                Some(Signature::NotOurs(_))
            ));
        }
        assert!(matches!(
            trust_result(0x8000_4005u32 as i32),
            Some(Signature::Unknown(_))
        ));
    }

    // ----- The package URL --------------------------------------------------------

    #[test]
    fn only_the_platforms_buckets_are_downloaded_from() {
        let ok = |u: &str| package_url_allowed(u, S1_PACKAGE_HOSTS, S1_PACKAGE_PATH);
        let presigned = "https://workedin-production.s3.ca-central-1.amazonaws.com/security/\
            agent-packages/sentinelone/abc.exe?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=A%2F2026";
        assert!(ok(presigned));
        assert!(ok(
            "HTTPS://workedin.s3.ca-central-1.amazonaws.com:443/security/agent-packages/s/a.pkg"
        ));
        assert!(ok(
            "https://workedin-demo.s3.ca-central-1.amazonaws.com/security/agent-packages/s/a.exe"
        ));
        for bad in [
            // Not https.
            "http://workedin.s3.ca-central-1.amazonaws.com/security/agent-packages/s/a.exe",
            // Another host, or ours as a prefix, a suffix or user info.
            "https://evil.example/security/agent-packages/s/a.exe",
            "https://workedin.s3.ca-central-1.amazonaws.com.evil.example/security/agent-packages/a",
            "https://evil.workedin.s3.ca-central-1.amazonaws.com/security/agent-packages/a",
            "https://workedin.s3.ca-central-1.amazonaws.com@evil.example/security/agent-packages/a",
            "https://workedin.s3.ca-central-1.amazonaws.com\\@evil.example/security/agent-packages/a",
            "https://workedin.s3.ca-central-1.amazonaws.com:8443/security/agent-packages/a",
            // Another folder, or one climbed out of.
            "https://workedin.s3.ca-central-1.amazonaws.com/other/a.exe",
            "https://workedin.s3.ca-central-1.amazonaws.com/security/agent-packages/../x",
            "https://workedin.s3.ca-central-1.amazonaws.com/security/agent-packages/%2E%2E/x",
            "https://workedin.s3.ca-central-1.amazonaws.com?/security/agent-packages/a",
            "",
            "https://",
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }

    // ----- Acronis' backup agent installer (WP-517) --------------------------------

    const ACRONIS_CA_KEY: &str = "BC6B22659D8C68E6E61E05F1D87225D4B8E048C0";
    const ACRONIS_ROOT: &str = "DDFB16CD4931C973A2037D3FC83A4D7D775D05E4";

    fn acronis_pin() -> SignerPin {
        windows_pin(ACRONIS_SIGNER, ACRONIS_SIGNER_THUMBPRINTS, "").with_registrations(ACRONIS_REGISTRATIONS)
    }

    fn acronis_issuer() -> IssuerPin {
        IssuerPin::new(ACRONIS_ISSUER_KEY_IDS, ACRONIS_ROOT_THUMBPRINTS)
    }

    /// Acronis' real chain, leaf first, with the leaf's thumbprint and registration number
    /// given (26.11.43601: DD7D28CE…, 26.11.43564: F8E5F0C0…; both CHE-113.666.835).
    fn acronis_chain(leaf_thumbprint: &str, registration: &str) -> Vec<ChainCert> {
        vec![
            ChainCert {
                registration: registration.to_string(),
                ..cert(
                    "Acronis International GmbH",
                    leaf_thumbprint,
                    "64565DD095D8D6F2C7783679C60AE27F8028CE8F",
                    "1.3.6.1.5.5.7.3.3",
                )
            },
            cert(
                "DigiCert Trusted G4 Code Signing RSA4096 SHA256 2021 CA1",
                "F4AB64493FEAF833B1F6D30EF02D53FDBBB6CF8F",
                ACRONIS_CA_KEY,
                "",
            ),
            cert(
                "DigiCert Trusted Root G4",
                ACRONIS_ROOT,
                "ECD7E382D2715D644CDF2E673FE7BA98AE1C0F4F",
                "",
            ),
        ]
    }

    #[test]
    fn the_baked_acronis_pin_is_a_real_pin() {
        let p = acronis_pin();
        assert!(p.is_set());
        assert!(p.refused.is_empty(), "{:?}", p.refused);
        assert_eq!(p.registrations, vec!["CHE-113.666.835".to_string()]);
        assert_eq!(p.thumbprints.len(), 2);
        let i = acronis_issuer();
        assert!(i.is_set() && i.refused.is_empty());
    }

    #[test]
    fn acronis_installers_pass_whichever_of_its_certificates_signed_them() {
        for leaf in [
            "DD7D28CECFE09359EB635248D52A6A53C050767E", // 26.11.43601
            "F8E5F0C01461B5802CA1C3E5439ED473C7BB30A7", // 26.11.43564
            "0123456789ABCDEF0123456789ABCDEF01234567", // its next certificate
        ] {
            assert_eq!(
                windows_chain_signature(&acronis_chain(leaf, "CHE-113.666.835"), &acronis_pin(), &acronis_issuer()),
                Signature::Ours,
                "{leaf}"
            );
        }
    }

    #[test]
    fn a_new_acronis_certificate_without_its_registration_needs_a_pinned_thumbprint() {
        let unknown = "0123456789ABCDEF0123456789ABCDEF01234567";
        assert!(matches!(
            windows_chain_signature(&acronis_chain(unknown, ""), &acronis_pin(), &acronis_issuer()),
            Signature::NotOurs(why) if why.contains("without a pinned") && why.contains(unknown)
        ));
        // A known thumbprint still passes on its own.
        assert_eq!(
            windows_chain_signature(
                &acronis_chain("DD7D28CECFE09359EB635248D52A6A53C050767E", ""),
                &acronis_pin(),
                &acronis_issuer()
            ),
            Signature::Ours
        );
    }

    #[test]
    fn another_company_on_the_same_ca_is_refused_even_with_acronis_name() {
        // Same DigiCert CA and root, Acronis' name, another company's registration.
        let unknown = "0123456789ABCDEF0123456789ABCDEF01234567";
        assert!(matches!(
            windows_chain_signature(&acronis_chain(unknown, "CHE-999.999.999"), &acronis_pin(), &acronis_issuer()),
            Signature::NotOurs(_)
        ));
        // Another name with Acronis' registration.
        let mut chain = acronis_chain(unknown, "CHE-113.666.835");
        chain[0].common_name = "Acronis Internationa1 GmbH".to_string();
        assert!(matches!(
            windows_chain_signature(&chain, &acronis_pin(), &acronis_issuer()),
            Signature::NotOurs(why) if why.contains("signed by")
        ));
    }

    #[test]
    fn acronis_registration_counts_only_under_its_pinned_ca_and_root() {
        let mut other_ca = acronis_chain("DD7D28CECFE09359EB635248D52A6A53C050767E", "CHE-113.666.835");
        other_ca[1].key_id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string();
        assert!(matches!(
            windows_chain_signature(&other_ca, &acronis_pin(), &acronis_issuer()),
            Signature::NotOurs(why) if why.contains("not a pinned CA")
        ));
        let mut other_root = acronis_chain("DD7D28CECFE09359EB635248D52A6A53C050767E", "CHE-113.666.835");
        other_root[2].thumbprint = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_string();
        assert!(matches!(
            windows_chain_signature(&other_root, &acronis_pin(), &acronis_issuer()),
            Signature::NotOurs(why) if why.contains("not the pinned root")
        ));
    }

    #[test]
    fn acronis_chain_through_digicerts_cross_certificate_passes() {
        // What a computer that ends at the older root builds: leaf, CA, G4 cross-signed
        // by Assured ID, Assured ID Root CA.
        let mut chain = acronis_chain("DD7D28CECFE09359EB635248D52A6A53C050767E", "CHE-113.666.835");
        chain.pop();
        chain.push(cert("DigiCert Trusted Root G4", &"C".repeat(40), "ECD7E382D2715D644CDF2E673FE7BA98AE1C0F4F", ""));
        chain.push(cert(
            "DigiCert Assured ID Root CA",
            "0563B8630D62D75ABBC8AB1E4BDFB5A899B24D43",
            "45EBA2AFF492CB82312D518BA7A7219DF36DC80F",
            "",
        ));
        assert_eq!(windows_chain_signature(&chain, &acronis_pin(), &acronis_issuer()), Signature::Ours);
        // The CA is the certificate right above the leaf: a pinned key further up does
        // not stand in for it.
        let mut wrong_ca = chain.clone();
        wrong_ca[1].key_id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string();
        wrong_ca[2].key_id = ACRONIS_ISSUER_KEY_IDS.to_string();
        assert!(matches!(
            windows_chain_signature(&wrong_ca, &acronis_pin(), &acronis_issuer()),
            Signature::NotOurs(why) if why.contains("not a pinned CA")
        ));
        // Another DigiCert root above it is still refused.
        let last = chain.len() - 1;
        chain[last].common_name = "DigiCert Global Root CA".to_string();
        chain[last].thumbprint = "A8985D3A65E5E5C4B2D7D66D40C6DD2FB19C5436".to_string();
        assert!(matches!(
            windows_chain_signature(&chain, &acronis_pin(), &acronis_issuer()),
            Signature::NotOurs(why) if why.contains("not the pinned root")
        ));
    }

    #[test]
    fn a_registration_pin_must_look_like_one() {
        let p = windows_pin(ACRONIS_SIGNER, "", "").with_registrations("CHE-113.666.835, GmbH, , 12345");
        assert_eq!(p.registrations, vec!["CHE-113.666.835".to_string()]);
        assert_eq!(p.refused, vec!["GmbH".to_string(), "12345".to_string()]);
        // Only a name, nothing else: pins nothing.
        assert!(!windows_pin(ACRONIS_SIGNER, "", "").with_registrations("").is_set());
    }
}
