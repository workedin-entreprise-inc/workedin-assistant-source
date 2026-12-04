//! Checks on a downloaded installer before anything runs it: its SHA-256, its
//! Authenticode signature (valid, and from our certificate) and the version the MSI
//! itself says it installs. Also where the previous version's installer is, for a
//! rollback.

use sha2::{Digest, Sha256};

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_matches(bytes: &[u8], expected: &str) -> bool {
    sha256_hex(bytes).eq_ignore_ascii_case(expected.trim())
}

/// The PowerShell that prints `<Status>|<thumbprint>|<EKU OIDs, ;-separated>|<signer subject>`
/// for a file. The subject is last because it's the one field a certificate's owner
/// chooses freely: whatever it contains (a `|` included) stays in it.
///
/// `Get-AuthenticodeSignature` comes from Windows PowerShell's own copy of its module
/// (under `$PSHOME`). Started from PowerShell 7, as on a GitHub Windows runner,
/// `powershell.exe` inherits a `PSModulePath` that lists PowerShell 7's modules first,
/// fails to load that copy, and printed only `|||` (WO-57).
pub fn authenticode_command(path: &str) -> String {
    format!(
        "Import-Module (Join-Path $PSHOME 'Modules\\Microsoft.PowerShell.Security\\Microsoft.PowerShell.Security.psd1'); \
         $s = Get-AuthenticodeSignature -LiteralPath '{}'; $c = $s.SignerCertificate; \
         $e = @($c.EnhancedKeyUsageList | ForEach-Object {{ $_.ObjectId }}) -join ';'; \
         Write-Output ([string]$s.Status + '|' + [string]$c.Thumbprint + '|' + $e + '|' + [string]$c.Subject)",
        path.replace('\'', "''")
    )
}

/// The PowerShell that prints the `ProductVersion` an MSI installs, read from the MSI's own
/// Property table (not from what the manifest says it is).
pub fn msi_version_command(path: &str) -> String {
    format!(
        "$i = New-Object -ComObject WindowsInstaller.Installer; \
         $d = $i.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $i, @('{}', 0)); \
         $v = $d.OpenView(\"SELECT Value FROM Property WHERE Property = 'ProductVersion'\"); $v.Execute(); \
         $r = $v.Fetch(); if ($r) {{ Write-Output $r.StringData(1) }}",
        path.replace('\'', "''")
    )
}

/// The version in the output of `msi_version_command`, if it printed one.
pub fn msi_version(output: &str) -> Option<String> {
    output.lines().map(str::trim).find(|l| !l.is_empty()).map(str::to_string)
}

/// The common name on our code-signing certificate (Azure Trusted Signing).
pub const DEFAULT_SIGNER: &str = "Workedin Entreprise Inc";

/// Which certificate our installers must be signed with. Azure Trusted Signing renews its
/// short-lived leaf certificate every few days, so the durable pin is the EKU it adds for
/// our validated identity (`1.3.6.1.4.1.311.97.<four numbers>`); exact thumbprints are
/// accepted too. Each list takes several values (comma-separated), so a renewal can be
/// rolled out before the old one stops. Empty lists accept nothing.
#[derive(Debug, Clone, Default)]
pub struct SignerPin {
    pub common_name: String,
    pub thumbprints: Vec<String>,
    pub ekus: Vec<String>,
    /// Registration numbers an Extended Validation leaf may carry in its subject's
    /// `serialNumber` (e.g. `CHE-113.666.835`), which the CA validated: they name the
    /// company itself, so they last across its certificates. Only checked with the
    /// issuing CA and root pinned too (see `agent_signature::windows_chain_signature`).
    pub registrations: Vec<String>,
    /// Values given that can't be a pin, so were left out (see `is_identity_eku`).
    pub refused: Vec<String>,
}

/// Trusted Signing's EKUs all sit under this arc.
const TRUSTED_SIGNING_ARC: &str = "1.3.6.1.4.1.311.97.";

/// Whether `oid` is a Trusted Signing identity EKU, the only kind of EKU that may be
/// pinned. Every Trusted Signing certificate, whoever it was issued to, also carries
/// generic ones under the same arc (`1.3.6.1.4.1.311.97.1.0` for public trust, and
/// short `…97.1.x.y` ones) and the plain code-signing EKU; pinning those would accept
/// any customer's signature. An identity EKU has four numbers after the arc.
pub fn is_identity_eku(oid: &str) -> bool {
    let Some(rest) = oid.strip_prefix(TRUSTED_SIGNING_ARC) else {
        return false;
    };
    let arcs: Vec<&str> = rest.split('.').collect();
    arcs.len() == 4
        && arcs.iter().all(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()))
        && arcs[0] != "1"
}

/// Whether `r` can be a company registration number: 6 to 40 letters, digits, `.`, `-`
/// or `/`, with at least 6 digits (so a stray word or an empty value never pins).
pub fn is_registration(r: &str) -> bool {
    (6..=40).contains(&r.len())
        && r.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'/'))
        && r.bytes().filter(u8::is_ascii_digit).count() >= 6
}

fn is_thumbprint(t: &str) -> bool {
    matches!(t.len(), 40 | 64) && t.bytes().all(|b| b.is_ascii_hexdigit())
}

impl SignerPin {
    pub fn new(common_name: &str, thumbprints: &str, ekus: &str) -> SignerPin {
        let list = |s: &str| -> Vec<String> {
            s.split(',').map(str::trim).filter(|v| !v.is_empty()).map(str::to_string).collect()
        };
        let mut pin = SignerPin { common_name: common_name.trim().to_string(), ..Default::default() };
        for t in list(thumbprints) {
            if is_thumbprint(&t) {
                pin.thumbprints.push(t.to_ascii_uppercase());
            } else {
                pin.refused.push(t);
            }
        }
        for e in list(ekus) {
            if is_identity_eku(&e) {
                pin.ekus.push(e);
            } else {
                pin.refused.push(e);
            }
        }
        pin
    }

    /// The pin with the EV registration numbers `list` (comma-separated) added; a value
    /// that can't be one (see `is_registration`) is left out.
    pub fn with_registrations(mut self, list: &str) -> SignerPin {
        for r in list.split(',').map(str::trim).filter(|v| !v.is_empty()) {
            if is_registration(r) {
                self.registrations.push(r.to_string());
            } else {
                self.refused.push(r.to_string());
            }
        }
        self
    }

    /// Whether anything can pass: a name and at least one thumbprint, identity EKU or
    /// registration number.
    pub fn is_set(&self) -> bool {
        !self.common_name.is_empty()
            && (!self.thumbprints.is_empty() || !self.ekus.is_empty() || !self.registrations.is_empty())
    }
}

/// What the output of `authenticode_command` says about a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    /// Validly signed with the pinned certificate.
    Ours,
    /// Checked, and not ours: unsigned, tampered with, or someone else's certificate.
    NotOurs(String),
    /// Couldn't be checked (PowerShell failed or printed something else, or Windows
    /// couldn't decide): says nothing about the file.
    Unknown(String),
}

/// One attribute of an X.500 subject such as
/// `CN=Workedin Entreprise Inc, O=Workedin Entreprise Inc, L=Montréal, C=CA`. Quoted
/// values (`O="A, B"`) are handled.
fn subject_attr(subject: &str, key: &str) -> Option<String> {
    let mut parts = Vec::new();
    let (mut cur, mut quoted) = (String::new(), false);
    for c in subject.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    parts.push(cur);
    parts.into_iter().find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k.trim().eq_ignore_ascii_case(key)).then(|| v.trim().to_string())
    })
}

/// Whether the output of `authenticode_command` says the file is validly signed with the
/// pinned certificate: a `Valid` signature, our common name, and a pinned thumbprint or
/// identity EKU. A valid certificate any other CA issued for the same name is refused, as
/// are `NotSigned`, `HashMismatch` (tampered) and `NotTrusted`. Output that isn't exactly
/// the four fields, with a known status, a hex thumbprint and OIDs, is `Unknown`.
pub fn signature(output: &str, pin: &SignerPin) -> Signature {
    let line = output.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
    let fields: Vec<&str> = line.splitn(4, '|').collect();
    let [status, thumbprint, ekus, subject] = fields[..] else {
        return Signature::Unknown(format!("unexpected output {line:?}"));
    };
    let (status, thumbprint) = (status.trim(), thumbprint.trim().to_ascii_uppercase());
    let well_formed = (thumbprint.is_empty() || is_thumbprint(&thumbprint))
        && ekus.bytes().all(|b| b.is_ascii_digit() || b == b'.' || b == b';');
    if !well_formed {
        return Signature::Unknown(format!("unexpected output {line:?}"));
    }
    match status {
        "Valid" => {}
        "NotSigned" | "HashMismatch" | "NotTrusted" | "Incompatible" | "NotSupportedFileFormat" => {
            return Signature::NotOurs(format!("signature status {status}"))
        }
        "" => return Signature::Unknown("PowerShell gave no signature (Get-AuthenticodeSignature failed)".to_string()),
        _ => return Signature::Unknown(format!("signature status {status:?}")),
    }
    if !pin.is_set() {
        return Signature::Unknown("this build has no signer pin".to_string());
    }
    if subject_attr(subject, "CN").map_or(true, |cn| cn != pin.common_name) {
        return Signature::NotOurs(format!("signed by {subject:?}"));
    }
    let pinned = pin.thumbprints.iter().any(|t| *t == thumbprint)
        || ekus.split(';').any(|e| pin.ekus.iter().any(|p| p == e));
    if pinned {
        Signature::Ours
    } else {
        Signature::NotOurs(format!("{subject:?} without a pinned thumbprint or identity EKU"))
    }
}

/// `signature(..) == Ours`.
pub fn signed_by(output: &str, pin: &SignerPin) -> bool {
    signature(output, pin) == Signature::Ours
}

/// The previous version's installer, from the new one's URL: releases are stored as
/// `releases/v<version>/workedin-assistant-<version>-<arch>.msi`, so it's the same URL
/// with the other version. None if the URL doesn't follow that pattern.
pub fn previous_url(new_url: &str, new_version: &str, previous_version: &str) -> Option<String> {
    let folder = format!("/v{new_version}/");
    let file = format!("-{new_version}-");
    if !new_url.contains(&folder) || !new_url.contains(&file) {
        return None;
    }
    Some(
        new_url
            .replace(&folder, &format!("/v{previous_version}/"))
            .replace(&file, &format!("-{previous_version}-")),
    )
}

/// The release folder's `SHA256SUMS.txt` (next to an installer URL).
pub fn sums_url(installer_url: &str) -> Option<String> {
    let (folder, _) = installer_url.rsplit_once('/')?;
    Some(format!("{folder}/SHA256SUMS.txt"))
}

/// The SHA-256 of `file_name` in a `sha256sum` listing (`<hex>  <name>` or `<hex> *<name>`).
pub fn sum_for(sums: &str, file_name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let (hex, name) = l.trim().split_once(char::is_whitespace)?;
        let name = name.trim().trim_start_matches('*');
        (name == file_name && hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| hex.to_ascii_lowercase())
    })
}

/// The file name at the end of a URL.
pub fn file_name(url: &str) -> Option<&str> {
    url.rsplit('/').next().filter(|n| !n.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const OURS: &str = "CN=Workedin Entreprise Inc, O=Workedin Entreprise Inc, L=Montréal, S=Québec, C=CA";
    const EKU: &str = "1.3.6.1.4.1.311.97.990309390.766961637.194916062.941502583";
    const TP: &str = "AB12AB12AB12AB12AB12AB12AB12AB12AB12AB12";
    const OTHER_TP: &str = "CD34CD34CD34CD34CD34CD34CD34CD34CD34CD34";
    /// What every Trusted Signing certificate carries, whoever it's for.
    const GENERIC: &str = "1.3.6.1.5.5.7.3.3;1.3.6.1.4.1.311.97.1.0";

    fn pin() -> SignerPin {
        SignerPin::new("Workedin Entreprise Inc", "", &format!("{EKU}, 1.3.6.1.4.1.311.97.111.222.333.444"))
    }

    fn line(status: &str, tp: &str, ekus: &str, subject: &str) -> String {
        format!("{status}|{tp}|{ekus}|{subject}")
    }

    #[test]
    fn only_a_valid_signature_from_the_pinned_identity_passes() {
        let ekus = format!("{GENERIC};{EKU}");
        assert!(signed_by(&format!("{}\r\n", line("Valid", TP, &ekus, OURS)), &pin()));
        assert!(!signed_by(&line("HashMismatch", TP, &ekus, OURS), &pin()));
        assert!(!signed_by("NotSigned|||", &pin()));
        assert!(!signed_by(&line("Valid", TP, &ekus, "CN=Someone Else, O=Workedin Entreprise Inc"), &pin()));
        assert!(!signed_by(&line("Valid", TP, &ekus, "CN=Workedin Entreprise Inc Evil, O=X"), &pin()));
        assert!(!signed_by("", &pin()));
        // Our name from another Trusted Signing customer: only the generic EKUs.
        assert!(!signed_by(&line("Valid", OTHER_TP, GENERIC, OURS), &pin()));
        // The old outputs (fewer fields) never pass.
        assert!(!signed_by(&format!("Valid|{OURS}"), &pin()));
        assert!(!signed_by(&format!("Valid|{OURS}|{TP}|{ekus}"), &pin()));
        // Quoted values with commas don't confuse the split.
        assert!(signed_by(&line("Valid", TP, EKU, r#"O="Workedin, Inc", CN=Workedin Entreprise Inc"#), &pin()));
    }

    #[test]
    fn a_hostile_subject_cant_shift_the_fields() {
        // A subject made to look like the rest of the line stays the subject.
        let hostile = format!("CN=Workedin Entreprise Inc|{TP}|{EKU}|CN=Workedin Entreprise Inc");
        assert_eq!(
            signature(&line("Valid", OTHER_TP, GENERIC, &hostile), &pin()),
            Signature::NotOurs(format!("signed by {hostile:?}"))
        );
        // Fields that aren't what they should be mean the output can't be trusted.
        assert!(matches!(signature(&line("Valid", "not hex", EKU, OURS), &pin()), Signature::Unknown(_)));
        assert!(matches!(signature(&line("Valid", TP, "1.2,x", OURS), &pin()), Signature::Unknown(_)));
    }

    #[test]
    fn what_couldnt_be_checked_is_told_apart_from_what_isnt_ours() {
        assert!(matches!(signature("", &pin()), Signature::Unknown(_)));
        assert!(matches!(signature("Cannot invoke method. Method invocation is supported only on core types", &pin()), Signature::Unknown(_)));
        assert!(matches!(signature(&line("UnknownError", TP, EKU, OURS), &pin()), Signature::Unknown(_)));
        let unpinned = SignerPin::new("Workedin Entreprise Inc", "", "");
        assert!(matches!(signature(&line("Valid", TP, EKU, OURS), &unpinned), Signature::Unknown(_)));
        assert!(matches!(signature(&line("NotSigned", "", "", ""), &pin()), Signature::NotOurs(_)));
        assert!(matches!(signature(&line("HashMismatch", TP, EKU, OURS), &pin()), Signature::NotOurs(_)));
    }

    #[test]
    fn only_identity_ekus_and_real_thumbprints_can_be_pinned() {
        assert!(is_identity_eku(EKU));
        for generic in [
            "1.3.6.1.4.1.311.97.1.0",
            "1.3.6.1.4.1.311.97.1.3.1",
            "1.3.6.1.4.1.311.97.1.4.1.2",
            "1.3.6.1.4.1.311.97.1.2.3.4",
            "1.3.6.1.5.5.7.3.3",
            "1.3.6.1.4.1.311.97.12.34.56",
            "1.3.6.1.4.1.311.97.1.2.3.4.5",
            "1.3.6.1.4.1.311.97.a.b.c.d",
        ] {
            assert!(!is_identity_eku(generic), "{generic} must not be pinnable");
        }
        let p = SignerPin::new("Workedin Entreprise Inc", "ab12, xyz", &format!("1.3.6.1.4.1.311.97.1.0, {EKU}"));
        assert_eq!(p.ekus, vec![EKU.to_string()]);
        assert!(p.thumbprints.is_empty());
        assert_eq!(p.refused, vec!["ab12".to_string(), "xyz".to_string(), "1.3.6.1.4.1.311.97.1.0".to_string()]);
        // Only the generic one given: nothing is pinned.
        assert!(!SignerPin::new("Workedin Entreprise Inc", "", "1.3.6.1.4.1.311.97.1.0").is_set());
    }

    #[test]
    fn a_pinned_thumbprint_passes_and_an_empty_pin_passes_nothing() {
        let by_thumbprint = SignerPin::new("Workedin Entreprise Inc", &format!("{}, {}", TP.to_lowercase(), "EF56".repeat(10)), "");
        assert!(signed_by(&line("Valid", TP, GENERIC, OURS), &by_thumbprint));
        assert!(!signed_by(&line("Valid", OTHER_TP, GENERIC, OURS), &by_thumbprint));
        let empty = SignerPin::new("Workedin Entreprise Inc", " ", "");
        assert!(!empty.is_set());
        assert!(!signed_by(&line("Valid", TP, EKU, OURS), &empty));
        assert!(!signed_by(&line("Valid", TP, EKU, OURS), &SignerPin::new("", TP, EKU)));
    }

    #[test]
    fn the_msi_version_is_its_first_line() {
        assert_eq!(msi_version("\r\n1.4.3\r\n").as_deref(), Some("1.4.3"));
        assert_eq!(msi_version(""), None);
        assert!(msi_version_command(r"C:\a'b.msi").contains(r"@('C:\a''b.msi', 0)"));
    }

    #[test]
    fn the_command_quotes_the_path() {
        assert!(authenticode_command(r"C:\a'b.msi").contains(r"-LiteralPath 'C:\a''b.msi'"));
    }

    #[test]
    fn the_command_uses_windows_powershells_own_security_module() {
        // Not whichever copy an inherited PSModulePath (PowerShell 7's) finds first.
        let c = authenticode_command(r"C:\x.msi");
        let import = c.find(r"Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')");
        assert!(import.is_some_and(|i| i < c.find("Get-AuthenticodeSignature").unwrap()));
    }

    #[test]
    fn a_signature_powershell_couldnt_read_is_unknown_not_ours() {
        // What a failed Get-AuthenticodeSignature printed on the runner (WO-57).
        assert_eq!(
            signature("|||\r\n", &pin()),
            Signature::Unknown("PowerShell gave no signature (Get-AuthenticodeSignature failed)".to_string())
        );
    }

    #[test]
    fn the_previous_installer_is_the_same_url_with_the_other_version() {
        let new = "https://downloads.workedin.ca/workedin-assistant/releases/v1.4.3/workedin-assistant-1.4.3-x86_64.msi";
        assert_eq!(
            previous_url(new, "1.4.3", "1.4.2").as_deref(),
            Some("https://downloads.workedin.ca/workedin-assistant/releases/v1.4.2/workedin-assistant-1.4.2-x86_64.msi")
        );
        assert_eq!(previous_url("https://x/other.msi", "1.4.3", "1.4.2"), None);
        assert_eq!(
            sums_url(new).as_deref(),
            Some("https://downloads.workedin.ca/workedin-assistant/releases/v1.4.3/SHA256SUMS.txt")
        );
        assert_eq!(file_name(new), Some("workedin-assistant-1.4.3-x86_64.msi"));
    }

    #[test]
    fn sums_are_read_from_a_sha256sum_listing() {
        let a = "a".repeat(64);
        let b = "B".repeat(64);
        let sums = format!(
            "{a}  workedin-assistant-1.4.2-x86_64-install.exe\n{b} *workedin-assistant-1.4.2-x86_64.msi\n"
        );
        assert_eq!(sum_for(&sums, "workedin-assistant-1.4.2-x86_64.msi"), Some("b".repeat(64)));
        assert_eq!(sum_for(&sums, "missing.msi"), None);
        assert_eq!(sum_for("short  x.msi", "x.msi"), None);
    }

    #[test]
    fn sha256_of_a_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(sha256_matches(b"abc", "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD "));
    }
}
