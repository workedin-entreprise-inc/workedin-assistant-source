//! The update channel's manifest (`<channel>/latest/version.json`, written by the
//! release workflow) and whether this computer should take what it offers.
//!
//! ```json
//! {"version":"1.4.3","url":"https://downloads.workedin.ca/workedin-assistant/releases/v1.4.3/workedin-assistant-1.4.3-x86_64.msi",
//!  "sha256":"…","notes":"","mandatory":false,
//!  "rolloutPercent":25,"paused":false,
//!  "platforms":{"windows-x86_64":{"url":"…","sha256":"…"}}}
//! ```
//!
//! The top-level `url`/`sha256` are the Windows x86_64 build, as before WP-83, so older
//! Assistants keep working. `platforms` is how other builds (macOS) are added later.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The build the top-level `url`/`sha256` describe.
pub const LEGACY_PLATFORM: &str = "windows-x86_64";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub version: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub mandatory: bool,
    /// Share of computers (0–100) offered this version; missing means everyone. 0, like
    /// `paused`, stops the rollout from our side.
    #[serde(default)]
    pub rollout_percent: Option<u32>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub platforms: BTreeMap<String, Artifact>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    pub url: String,
    pub sha256: String,
}

impl Manifest {
    /// The installer for `platform`, if the manifest has one.
    pub fn artifact_for(&self, platform: &str) -> Option<Artifact> {
        if let Some(a) = self.platforms.get(platform) {
            return Some(a.clone());
        }
        if platform == LEGACY_PLATFORM && !self.url.is_empty() {
            return Some(Artifact { url: self.url.clone(), sha256: self.sha256.clone() });
        }
        None
    }

    pub fn rollout(&self) -> u32 {
        if self.paused {
            0
        } else {
            self.rollout_percent.unwrap_or(100).min(100)
        }
    }
}

/// Where installers may come from: the manifest's own host, under the product's folder
/// (`https://downloads.workedin.ca/workedin-assistant/…`). A manifest pointing anywhere
/// else is refused, whatever it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Channel {
    host: String,
    prefix: String,
}

/// Split an https URL into its lowercased host and its path. None for anything that
/// isn't a plain `https://host/path` (no user info, no port, no backslashes).
fn split_https(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if host.is_empty()
        || host.contains(['@', ':', '\\'])
        || path.contains(['\\', '?', '#'])
        || path.split('/').any(|seg| seg == ".." || seg == ".")
        || path.contains('%')
    {
        return None;
    }
    Some((host.to_ascii_lowercase(), path.to_string()))
}

impl Channel {
    /// The channel of a manifest URL such as
    /// `https://downloads.workedin.ca/workedin-assistant/latest/version.json`: its host and
    /// first path segment.
    pub fn of_manifest(manifest_url: &str) -> Option<Channel> {
        let (host, path) = split_https(manifest_url)?;
        let first = path.trim_start_matches('/').split('/').next().filter(|s| !s.is_empty())?;
        Some(Channel { host, prefix: format!("/{first}/") })
    }

    pub fn allows(&self, url: &str) -> bool {
        match split_https(url) {
            Some((host, path)) => host == self.host && path.starts_with(&self.prefix),
            None => false,
        }
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// This computer's place in the rollout of `version`, 0–99. Stable for a computer and a
/// version (so raising the percentage only adds computers), and reshuffled per version
/// (so the same computers aren't always first).
pub fn rollout_bucket(device_uid: &str, version: &str) -> u32 {
    let digest = Sha256::digest(format!("{device_uid}:{version}").as_bytes());
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 100
}

/// A version to install, from a manifest that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub version: String,
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offer {
    UpToDate,
    /// The rollout is paused (or at 0 %).
    Paused,
    /// This computer isn't in the rollout's share yet.
    NotYet { bucket: u32, percent: u32 },
    /// This version already failed here and was rolled back; wait for the next one.
    Skipped,
    Update(Update),
}

/// What to do with `manifest`, for a computer running `current`. Err means the manifest
/// offers a newer version but can't be trusted as written (wrong host, bad checksum, no
/// build for this platform): nothing is downloaded.
pub fn decide(
    manifest: &Manifest,
    current: &str,
    platform: &str,
    device_uid: &str,
    channel: &Channel,
    failed_versions: &[String],
) -> Result<Offer, String> {
    if !crate::version::is_newer(&manifest.version, current) {
        return Ok(Offer::UpToDate);
    }
    let version = manifest.version.trim().to_string();
    let percent = manifest.rollout();
    if percent == 0 {
        return Ok(Offer::Paused);
    }
    if failed_versions.iter().any(|v| v.trim() == version) {
        return Ok(Offer::Skipped);
    }
    let artifact = manifest
        .artifact_for(platform)
        .ok_or_else(|| format!("the manifest has no {platform} build of {version}"))?;
    if !channel.allows(&artifact.url) {
        return Err(format!("the {version} installer isn't on our download channel"));
    }
    if !is_sha256_hex(artifact.sha256.trim()) {
        return Err(format!("the manifest has no valid SHA-256 for {version}"));
    }
    let bucket = rollout_bucket(device_uid, &version);
    if bucket >= percent {
        return Ok(Offer::NotYet { bucket, percent });
    }
    Ok(Offer::Update(Update {
        version,
        url: artifact.url,
        sha256: artifact.sha256.trim().to_ascii_lowercase(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MANIFEST_URL: &str = "https://downloads.workedin.ca/workedin-assistant/latest/version.json";
    const MSI: &str =
        "https://downloads.workedin.ca/workedin-assistant/releases/v1.4.3/workedin-assistant-1.4.3-x86_64.msi";
    const SHA: &str = "9f2c3b1a9f2c3b1a9f2c3b1a9f2c3b1a9f2c3b1a9f2c3b1a9f2c3b1a9f2c3b1a";

    fn channel() -> Channel {
        Channel::of_manifest(MANIFEST_URL).unwrap()
    }

    fn manifest(json: &str) -> Manifest {
        serde_json::from_str(json).unwrap()
    }

    fn today() -> Manifest {
        // Exactly what release-windows.yml wrote before WP-83.
        manifest(&format!(
            r#"{{"version":"1.4.3","url":"{MSI}","sha256":"{SHA}","notes":"","mandatory":false}}"#
        ))
    }

    #[test]
    fn a_manifest_from_before_wp83_offers_the_windows_build_to_everyone() {
        let offer = decide(&today(), "1.4.2", LEGACY_PLATFORM, "uid", &channel(), &[]).unwrap();
        assert_eq!(
            offer,
            Offer::Update(Update { version: "1.4.3".into(), url: MSI.into(), sha256: SHA.into() })
        );
    }

    #[test]
    fn the_release_workflows_manifest_reads_back() {
        // As release-windows.yml writes it since WP-83.
        let m = manifest(&format!(
            r#"{{"version": "1.4.3", "url": "{MSI}", "sha256": "{SHA}", "notes": "", "mandatory": false,
                "rolloutPercent": 25, "paused": false,
                "platforms": {{"windows-x86_64": {{"url": "{MSI}", "sha256": "{SHA}"}}}}}}"#
        ));
        assert_eq!(m.rollout(), 25);
        assert_eq!(m.artifact_for(LEGACY_PLATFORM), Some(Artifact { url: MSI.into(), sha256: SHA.into() }));
    }

    #[test]
    fn never_the_same_or_an_older_version() {
        assert_eq!(decide(&today(), "1.4.3", LEGACY_PLATFORM, "u", &channel(), &[]), Ok(Offer::UpToDate));
        assert_eq!(decide(&today(), "1.5.0", LEGACY_PLATFORM, "u", &channel(), &[]), Ok(Offer::UpToDate));
    }

    #[test]
    fn a_paused_or_zero_rollout_offers_nothing() {
        let mut m = today();
        m.paused = true;
        assert_eq!(decide(&m, "1.4.2", LEGACY_PLATFORM, "u", &channel(), &[]), Ok(Offer::Paused));
        let mut m = today();
        m.rollout_percent = Some(0);
        assert_eq!(decide(&m, "1.4.2", LEGACY_PLATFORM, "u", &channel(), &[]), Ok(Offer::Paused));
    }

    #[test]
    fn a_version_that_was_rolled_back_here_is_skipped() {
        let failed = vec!["1.4.3".to_string()];
        assert_eq!(decide(&today(), "1.4.2", LEGACY_PLATFORM, "u", &channel(), &failed), Ok(Offer::Skipped));
    }

    #[test]
    fn installers_off_our_channel_are_refused() {
        for url in [
            "https://evil.example/workedin-assistant/releases/v1.4.3/x.msi",
            "http://downloads.workedin.ca/workedin-assistant/releases/v1.4.3/x.msi",
            "https://downloads.workedin.ca/other-product/x.msi",
            "https://downloads.workedin.ca/workedin-assistant/../other/x.msi",
            "https://downloads.workedin.ca@evil.example/workedin-assistant/x.msi",
            "https://downloads.workedin.ca:8443/workedin-assistant/x.msi",
            "https://downloads.workedin.ca/workedin-assistant/%2e%2e/x.msi",
            "https://downloads.workedin.ca.evil.example/workedin-assistant/x.msi",
        ] {
            let mut m = today();
            m.url = url.to_string();
            assert!(
                decide(&m, "1.4.2", LEGACY_PLATFORM, "u", &channel(), &[]).is_err(),
                "{url} was accepted"
            );
        }
    }

    #[test]
    fn a_missing_or_malformed_checksum_is_refused() {
        for sha in ["", "abc", &"z".repeat(64)] {
            let mut m = today();
            m.sha256 = sha.to_string();
            assert!(decide(&m, "1.4.2", LEGACY_PLATFORM, "u", &channel(), &[]).is_err());
        }
    }

    #[test]
    fn other_platforms_need_their_own_entry() {
        assert!(decide(&today(), "1.4.2", "macos-aarch64", "u", &channel(), &[]).is_err());
        let mut m = today();
        m.platforms.insert(
            "macos-aarch64".into(),
            Artifact {
                url: "https://downloads.workedin.ca/workedin-assistant/releases/v1.4.3/a.pkg".into(),
                sha256: SHA.into(),
            },
        );
        assert!(matches!(
            decide(&m, "1.4.2", "macos-aarch64", "u", &channel(), &[]),
            Ok(Offer::Update(_))
        ));
    }

    #[test]
    fn the_rollout_takes_roughly_its_share_and_only_grows() {
        let uids: Vec<String> = (0..2000).map(|i| format!("device-{i}")).collect();
        let take = |percent: u32| -> Vec<bool> {
            let mut m = today();
            m.rollout_percent = Some(percent);
            uids.iter()
                .map(|u| matches!(decide(&m, "1.4.2", LEGACY_PLATFORM, u, &channel(), &[]), Ok(Offer::Update(_))))
                .collect()
        };
        let quarter = take(25);
        let half = take(50);
        let n = quarter.iter().filter(|t| **t).count();
        assert!((400..600).contains(&n), "25 % took {n} of 2000");
        // Whoever was in at 25 % is still in at 50 %.
        assert!(quarter.iter().zip(&half).all(|(q, h)| !*q || *h));
        assert!(take(100).iter().all(|t| *t));
        // Over 100 is just everyone.
        assert!(take(250).iter().all(|t| *t));
    }

    #[test]
    fn the_bucket_is_stable_per_computer_and_version() {
        assert_eq!(rollout_bucket("a", "1.4.3"), rollout_bucket("a", "1.4.3"));
        assert!(rollout_bucket("a", "1.4.3") < 100);
    }

    #[test]
    fn the_channel_is_the_manifests_host_and_product_folder() {
        let c = channel();
        assert!(c.allows(MSI));
        assert!(c.allows("https://DOWNLOADS.workedin.ca/workedin-assistant/x.msi"));
        assert!(Channel::of_manifest("http://downloads.workedin.ca/workedin-assistant/latest/version.json").is_none());
        assert!(Channel::of_manifest("https://downloads.workedin.ca/").is_none());
    }
}
