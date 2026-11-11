//! Release check (WP-83): runs the self-update's own checks on freshly signed MSIs, so a
//! release the installed Assistants would refuse (a wrong or missing signer pin, another
//! certificate name) fails its build instead of stranding them on the old version.
//!
//! `verify-installer --check-pin` checks only the pin. `verify-installer <version>
//! <file.msi>...` also checks each MSI's signature and the version it installs. The pin
//! comes from the same variables the app is built with: `WORKEDIN_UPDATE_SIGNER`
//! (optional), `WORKEDIN_UPDATE_SIGNER_EKUS` and `WORKEDIN_UPDATE_SIGNER_THUMBPRINTS`.
//! Windows only (PowerShell).

use std::process::{exit, Command};
use workedin_update::verify::{self, Signature, SignerPin};

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

/// Windows PowerShell's output and errors. It's started without the step's
/// `PSModulePath`: CI steps run in PowerShell 7, whose module paths break Windows
/// PowerShell's own modules (WO-57); the installed Assistants never have them.
fn powershell(command: &str) -> (String, String) {
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", command])
        .env_remove("PSModulePath")
        .output();
    match out {
        Ok(out) => (
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ),
        Err(e) => {
            eprintln!("can't run PowerShell: {e}");
            exit(2);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let signer = env("WORKEDIN_UPDATE_SIGNER");
    let signer = if signer.trim().is_empty() { verify::DEFAULT_SIGNER.to_string() } else { signer };
    let pin = SignerPin::new(&signer, &env("WORKEDIN_UPDATE_SIGNER_THUMBPRINTS"), &env("WORKEDIN_UPDATE_SIGNER_EKUS"));
    let mut ok = true;
    if !pin.refused.is_empty() {
        eprintln!(
            "::error::These signer pins aren't a Trusted Signing identity EKU (1.3.6.1.4.1.311.97.<four numbers>, \
             not the generic 1.3.6.1.4.1.311.97.1.0 every customer has) or a certificate thumbprint: {:?}",
            pin.refused
        );
        ok = false;
    }
    if !pin.is_set() {
        eprintln!("::error::No signer pin: set ASSISTANT_SIGNER_EKUS (or ASSISTANT_SIGNER_THUMBPRINTS).");
        ok = false;
    }
    if args.first().map(String::as_str) == Some("--check-pin") || !ok {
        exit(if ok { 0 } else { 1 });
    }
    let Some((version, files)) = args.split_first().filter(|(_, f)| !f.is_empty()) else {
        eprintln!("usage: verify-installer --check-pin | verify-installer <version> <file.msi>...");
        exit(2);
    };
    for file in files {
        let (out, errors) = powershell(&verify::authenticode_command(file));
        match verify::signature(&out, &pin) {
            Signature::Ours => println!("{file}: signed with the pinned certificate"),
            Signature::NotOurs(why) => {
                eprintln!("::error::{file}: the Assistants would refuse it: {why}");
                ok = false;
            }
            Signature::Unknown(why) => {
                eprintln!("::error::{file}: the Assistants would refuse it: {why}");
                if !errors.is_empty() {
                    eprintln!("PowerShell said: {errors}");
                }
                ok = false;
            }
        }
        let (out, errors) = powershell(&verify::msi_version_command(file));
        if verify::msi_version(&out).is_none() && !errors.is_empty() {
            eprintln!("PowerShell said: {errors}");
        }
        match verify::msi_version(&out) {
            Some(v) if workedin_update::version::same(&v, version) => println!("{file}: installs {v}"),
            Some(v) => {
                eprintln!("::error::{file} installs {v}, not {version}");
                ok = false;
            }
            None => {
                eprintln!("::error::{file}: can't read which version it installs");
                ok = false;
            }
        }
    }
    exit(if ok { 0 } else { 1 });
}
