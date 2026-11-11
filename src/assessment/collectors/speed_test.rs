// Internet speed-test collector (WP-60, opt-in). Measures download + upload
// throughput against the Workedin server's own speed-test endpoints (first-party,
// no third-party dependency): on the server the platform names for the run (the
// environment's public site, which serves the same API), else the API server. NOT
// in the standard profile — it costs bandwidth and time, so it runs only when its
// dedicated profile is requested. A direction that
// fails, times out, or is rate-limited (429) records Unknown (None), never 0 Mbps,
// and is not retried in a loop.
//
// Server contract (platform PR #338):
//   GET  /api/v1/assistant/speed-test/download?bytes=N  (262144..=10485760), bearer
//        auth (a paired computer's device key, WP-196), exact Content-Length, random
//        incompressible body.
//   POST /api/v1/assistant/speed-test/upload  Content-Type application/octet-stream,
//        body <= 10485760 with Content-Length; replies { "bytes": n }.
//   Rate limit: one of each per 5 min/user → 429 + Retry-After.

use async_trait::async_trait;
use hbb_common::{tokio, ResultType};
use std::time::{Duration, Instant};

use crate::assessment::collector::{
    Category, Collector, CollectorContext, CollectorFacts, CollectorId, CollectorMeta, CollectorOutput,
};
use crate::assessment::error::CollectorError;
use crate::assessment::facts::SpeedTestInformation;
use crate::workedin::api::Credential;

/// Bytes to pull for the download test (the contract default, within 256 KiB..10 MiB).
const DOWNLOAD_BYTES: u64 = 5_242_880;
/// Bytes to push for the upload test (<= the contract's 10 MiB cap).
const UPLOAD_BYTES: usize = 5_242_880;
/// Per-direction wall-clock cap.
const DIRECTION_TIMEOUT_SECS: u64 = 30;

pub struct SpeedTestCollector;

#[async_trait]
impl Collector for SpeedTestCollector {
    fn meta(&self) -> CollectorMeta {
        CollectorMeta {
            id: CollectorId::SpeedTest,
            name: "Internet Speed Test",
            category: Category::Network,
            version: 1,
            dependencies: &[],
            requires_elevation: false,
            est_ms: 60_000, // up to ~30s each way
            // Bandwidth-bound: don't run it alongside other collectors or the
            // measurement would be skewed by their traffic.
            parallel_safe: false,
        }
    }

    async fn collect(&self, ctx: &CollectorContext) -> CollectorOutput {
        let named = ctx.speed_test_server.clone();
        tokio::task::spawn_blocking(move || collect_blocking(named.as_deref()))
            .await
            .unwrap_or_else(|_| CollectorOutput::Failed(CollectorError::unexpected("speed-test collector task panicked")))
    }
}

/// Megabits per second for `bytes` transferred in `elapsed`. Pure → unit-testable.
/// `None` when the inputs can't yield a meaningful rate (no time elapsed or no
/// bytes), so a degenerate measurement never becomes a bogus number.
pub fn mbps(bytes: u64, elapsed: Duration) -> Option<f64> {
    let secs = elapsed.as_secs_f64();
    if bytes == 0 || secs <= 0.0 {
        return None;
    }
    Some((bytes as f64) * 8.0 / secs / 1_000_000.0)
}

/// The server to measure against: the one the platform named for this run, else
/// the API server. The device's credential goes with the requests, so only an https URL
/// on a Workedin host (workedin.ca or a subdomain) is taken. The URL is read with
/// the parser reqwest uses, and the origin it produced is returned, so the host
/// checked is the host the requests go to (`\` reads as `/`, for one). Pure.
pub fn speed_test_base(named: Option<&str>, api_base: &str) -> String {
    named
        .and_then(crate::workedin::workedin_origin)
        .unwrap_or_else(|| api_base.to_owned())
}

/// The host (host[:port]) from a server base URL, for the `server` field.
/// Pure. Strips the scheme and any path; empty string if it can't be determined.
pub fn api_host(api_base: &str) -> String {
    let after_scheme = api_base.split_once("://").map(|(_, r)| r).unwrap_or(api_base);
    after_scheme.split('/').next().unwrap_or("").to_string()
}

/// Fill a buffer with pseudo-random (incompressible) bytes without pulling in an
/// RNG dependency — a xorshift64 seeded from the clock. Good enough: the body is
/// sent as `application/octet-stream` with no content encoding, so the server just
/// times the bytes.
fn random_bytes(len: usize) -> Vec<u8> {
    let mut state: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E3779B97F4A7C15)
        | 1;
    let mut buf = vec![0u8; len];
    for chunk in buf.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    buf
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn client() -> ResultType<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(DIRECTION_TIMEOUT_SECS))
        .build()?)
}

fn collect_blocking(named_server: Option<&str>) -> CollectorOutput {
    let Some(credential) = Credential::current() else {
        return CollectorOutput::Unsupported("neither signed in nor added with a code; the speed test needs a credential".to_owned());
    };
    // A computer's key goes only to a Workedin server (WP-196).
    let api_base = match &credential {
        Credential::DeviceKey(_) => crate::workedin::device_api_base(),
        Credential::Session(_) => Some(crate::workedin::api_base()),
    };
    let Some(api_base) = api_base else {
        return CollectorOutput::Unsupported("this computer's server isn't a Workedin server; its key stays here".to_owned());
    };
    let base = speed_test_base(named_server, &api_base);

    // One client, reused for both directions: the download warms the connection
    // pool so the upload reuses the same connection and its timing isn't inflated
    // by a fresh TCP+TLS handshake. Download runs first for that reason.
    let client = match client() {
        Ok(c) => c,
        Err(_) => {
            return CollectorOutput::Failed(CollectorError::unexpected("speed-test http client build failed"))
        }
    };
    let down_mbps = measure_download(&client, &base, &credential).and_then(|(b, d)| mbps(b, d));
    let up_mbps = measure_upload(&client, &base, &credential).and_then(|(b, d)| mbps(b, d));

    let info = SpeedTestInformation {
        down_mbps,
        up_mbps,
        measured_at: now_unix(),
        server: api_host(&base),
    };
    // Only a clean Success when BOTH directions measured. If either is Unknown
    // (rate-limited / unreachable) report Partial so a half-measured run isn't shown
    // as a full success, while still carrying whatever did measure + server/time.
    match (down_mbps, up_mbps) {
        (Some(_), Some(_)) => CollectorOutput::Facts(CollectorFacts::SpeedTest(info)),
        (down, _) => {
            let missing = if down.is_none() { "download" } else { "upload" };
            CollectorOutput::Partial(
                CollectorFacts::SpeedTest(info),
                format!("speed test could not measure the {missing} direction"),
            )
        }
    }
}

/// Download the test payload and return (bytes actually read, elapsed from the
/// first body byte to the last). `None` on any failure / non-2xx (incl. 429) — the
/// caller records Unknown and does not retry.
fn measure_download(
    client: &reqwest::blocking::Client,
    base: &str,
    credential: &Credential,
) -> Option<(u64, Duration)> {
    let url = format!("{base}/api/v1/assistant/speed-test/download?bytes={DOWNLOAD_BYTES}");
    let resp = credential
        .apply(client.get(url))
        // Ask for the raw bytes so timing/counting isn't distorted by decompression.
        .header("Accept-Encoding", "identity")
        .send()
        .ok()?;
    if !resp.status().is_success() {
        return None; // 429 rate-limit, 400, auth, etc. → Unknown
    }
    // `send()` has returned the response headers (~first byte); time the body read,
    // per the contract ("first byte to last"). On a loopback/LAN link the kernel may
    // already have buffered the whole body by now, giving an inflated rate — that's a
    // dev/mock artifact; against a remote server the body streams and the timing is
    // real.
    let start = Instant::now();
    let bytes = resp.bytes().ok()?;
    let elapsed = start.elapsed();
    Some((bytes.len() as u64, elapsed))
}

/// Upload a random payload and return (bytes the server counted, whole-request
/// elapsed). `None` on any failure / non-2xx.
fn measure_upload(
    client: &reqwest::blocking::Client,
    base: &str,
    credential: &Credential,
) -> Option<(u64, Duration)> {
    let url = format!("{base}/api/v1/assistant/speed-test/upload");
    let body = random_bytes(UPLOAD_BYTES);
    let start = Instant::now();
    let resp = credential
        .apply(client.post(url))
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(body) // reqwest sets Content-Length from the Vec
        .send()
        .ok()?;
    let elapsed = start.elapsed();
    if !resp.status().is_success() {
        return None;
    }
    // Use the server's confirmed received-byte count. If the reply isn't the
    // expected { "bytes": n }, we can't confirm the transfer → Unknown (None),
    // rather than assuming the whole payload landed and inflating the rate.
    let counted = resp
        .json::<serde_json::Value>()
        .ok()
        .and_then(|v| v["bytes"].as_u64())?;
    Some((counted, elapsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mbps_matches_known_rates() {
        // 1 MB in 1 s = 8 Mbit/s.
        let r = mbps(1_000_000, Duration::from_secs(1)).unwrap();
        assert!((r - 8.0).abs() < 1e-9, "got {r}");
        // 5 MiB in 2 s.
        let r = mbps(5_242_880, Duration::from_secs(2)).unwrap();
        assert!((r - 20.971_52).abs() < 1e-6, "got {r}");
        // Degenerate inputs → None, never a bogus 0/inf.
        assert!(mbps(0, Duration::from_secs(1)).is_none());
        assert!(mbps(1_000_000, Duration::from_secs(0)).is_none());
    }

    #[test]
    fn speed_test_base_takes_the_named_https_server_else_the_api() {
        let api = "https://api.dev.workedin.ca";
        assert_eq!(speed_test_base(Some("https://web.demo.workedin.ca"), api), "https://web.demo.workedin.ca");
        assert_eq!(speed_test_base(Some(" https://workedin.ca/ "), api), "https://workedin.ca");
        // Not named, blank, or not https (the device's token goes with the requests).
        assert_eq!(speed_test_base(None, api), api);
        assert_eq!(speed_test_base(Some(""), api), api);
        assert_eq!(speed_test_base(Some("https://"), api), api);
        assert_eq!(speed_test_base(Some("http://web.demo.workedin.ca"), api), api);
        // Only a Workedin host, and only a bare host (no path, port or credentials).
        assert_eq!(speed_test_base(Some("https://example.com"), api), api);
        assert_eq!(speed_test_base(Some("https://notworkedin.ca"), api), api);
        assert_eq!(speed_test_base(Some("https://workedin.ca.example.com"), api), api);
        assert_eq!(speed_test_base(Some("https://user@workedin.ca"), api), api);
        assert_eq!(speed_test_base(Some("https://workedin.ca:8443"), api), api);
        assert_eq!(speed_test_base(Some("https://workedin.ca/api"), api), api);
        assert_eq!(speed_test_base(Some("https://workedin.ca?x=1"), api), api);
        // The host the requests would really reach is the one checked.
        assert_eq!(speed_test_base(Some("https://evil.example\\.workedin.ca"), api), api);
        assert_eq!(speed_test_base(Some("https://WEB.Demo.workedin.ca"), api), "https://web.demo.workedin.ca");
        assert_eq!(api_host(&speed_test_base(Some("https://workedin.ca"), api)), "workedin.ca");
    }

    #[test]
    fn api_host_strips_scheme_and_path() {
        assert_eq!(api_host("https://api.workedin.ca"), "api.workedin.ca");
        assert_eq!(api_host("http://localhost:8080"), "localhost:8080");
        assert_eq!(api_host("https://api.workedin.ca/api/v1"), "api.workedin.ca");
        assert_eq!(api_host("localhost:8080"), "localhost:8080");
    }

    #[test]
    fn random_bytes_fills_exact_length() {
        assert_eq!(random_bytes(100).len(), 100);
        assert_eq!(random_bytes(5_242_880).len(), 5_242_880);
        // Not all-zero (it carries entropy, so it's not trivially compressible).
        assert!(random_bytes(64).iter().any(|&b| b != 0));
    }

    #[test]
    fn speed_test_is_opt_in_only() {
        use crate::assessment::collector::CollectorId;
        use crate::assessment::profile::AssessmentProfile;
        // The speed test is NOT part of a normal scan...
        assert!(!AssessmentProfile::standard().collectors.contains(&CollectorId::SpeedTest));
        assert!(!AssessmentProfile::quick().collectors.contains(&CollectorId::SpeedTest));
        // ...only its dedicated opt-in profile.
        assert!(AssessmentProfile::by_id("speedtest").collectors.contains(&CollectorId::SpeedTest));
        assert!(AssessmentProfile::by_id("standard-speedtest").collectors.contains(&CollectorId::SpeedTest));
    }
}
