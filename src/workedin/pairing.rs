// Add a company computer with a code it shows (WP-195). Nobody signs in on the
// computer: the Assistant asks the platform for a code, the owner types it on their
// Devices page, the person at the computer accepts once, and from then on the
// secret generated here is the computer's credential (`X-Workedin-Device-Key`).
//
// The UI drives this and never decides anything itself: every call returns a small
// JSON reply the code screen renders. The steps run where the computer's options are
// kept, which creates and holds the secret (WP-333): on an installed computer the
// service, which the UI asks over IPC (`Data::WorkedinPairing`), so the secret never
// reaches the UI or the user's profile. The secret never leaves that process except
// in the platform's header, and is never logged; only its hash is sent to get a code.

use hbb_common::base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hbb_common::log;
use hbb_common::rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::api::{client, device_url, DEVICE_KEY_HEADER};

const PAIRINGS: &str = "/public/assistant/pairings";

/// A new secret: 32 random bytes, base64url without padding.
pub fn generate_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Lowercase hex SHA-256 of the secret string. Pure.
pub fn secret_hash(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

fn unavailable() -> Value {
    json!({ "error": "unavailable" })
}

/// The reply to asking for a code, for the UI. A 400 carries the platform's reason
/// to show. `retry_after` is the 429's Retry-After, in seconds. Pure.
fn start_reply(http: u16, body: &str, retry_after: Option<u64>) -> Value {
    if http == 429 {
        return json!({ "error": "rate_limited", "retryAfter": retry_after });
    }
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    if http == 400 {
        return json!({ "error": "refused", "message": v["message"] });
    }
    let (id, code) = (v["pairingId"].as_str(), v["code"].as_str());
    match (http, id, code) {
        (200..=299, Some(id), Some(code)) if !id.is_empty() && !code.is_empty() => json!({
            "pairingId": id,
            "code": code,
            "expiresAt": v["expiresAt"],
        }),
        _ => unavailable(),
    }
}

/// The reply to polling a pairing, for the UI. A 404 (unknown id or wrong key, the
/// same answer on purpose) reads as `UNKNOWN`: the UI asks for a new code. Pure.
fn status_reply(http: u16, body: &str) -> Value {
    if http == 404 {
        return json!({ "status": "UNKNOWN" });
    }
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    match (http, v["status"].as_str()) {
        (200..=299, Some(status)) => json!({
            "status": status,
            "companyName": v["companyName"],
            "expiresAt": v["expiresAt"],
            // WP-289: the company adds it for remote access only, without protecting it.
            "remoteOnly": v["remoteOnly"].as_bool().unwrap_or(false),
        }),
        _ => unavailable(),
    }
}

/// The reply to accepting, for the UI. A 400 means nothing was registered (the code
/// expired, the subscription filled up, or this computer can't install by itself)
/// and carries the message to show; a 404 means the same without one. Pure.
fn accept_reply(http: u16, body: &str) -> Value {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    match http {
        200..=299 => json!({ "status": "PAIRED", "companyName": v["companyName"] }),
        400 | 404 => json!({ "error": "rejected", "message": v["message"] }),
        _ => unavailable(),
    }
}

/// Everything after a pairing went through: keep the credential, tell the platform
/// about this computer now, and start the heartbeat. Safe to repeat.
fn finish(reply: &Value) {
    super::set_paired(reply["companyName"].as_str().unwrap_or_default());
    log::info!("Workedin computer paired");
    if let Err(e) = super::api::register_device() {
        log::debug!("workedin register_device after pairing failed: {e}");
    }
    super::api::start_heartbeat();
}

/// Whether an `expiresAt` is already over. Unreadable reads as not over. Pure.
fn already_expired(expires_at: &str, now: chrono::DateTime<chrono::Utc>) -> bool {
    chrono::DateTime::parse_from_rfc3339(expires_at).map_or(false, |at| at < now)
}

/// How long the UI waits for the service to run a step: the longest, asking for a
/// code, may take a few platform requests in a row.
const SERVICE_TIMEOUT_MS: u64 = 100_000;

/// Run `action` where the computer's options are kept: here when this process is the
/// service or has none (a portable run), else in the service.
fn run(action: &str, pairing_id: &str) -> String {
    if !super::service_owns_secrets() {
        return run_here(action, pairing_id);
    }
    // The UI's copy of the pairing state follows the service's afterwards.
    let reply = crate::ipc::workedin_pairing(action, pairing_id, SERVICE_TIMEOUT_MS);
    crate::ipc::get_options();
    reply.unwrap_or_else(|| unavailable().to_string())
}

/// A pairing step, in the process that holds the computer's options. `pairing_id`
/// comes from the UI, so it's checked before it goes into a URL.
pub fn run_here(action: &str, pairing_id: &str) -> String {
    // One step at a time: two UIs asking for a code at once must not each create a
    // secret, the second replacing the one the first code was asked with.
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let checked = || super::ipc_guard::is_pairing_id(pairing_id);
    match action {
        "start" => start_attempt(true).to_string(),
        "status" if checked() => status_value(pairing_id).to_string(),
        "accept" if checked() => accept_here(pairing_id, false),
        "accept-remote-only" if checked() => accept_here(pairing_id, true),
        "decline" if checked() => {
            decline_here(pairing_id);
            String::new()
        }
        "status" => json!({ "status": "UNKNOWN" }).to_string(),
        _ => unavailable().to_string(),
    }
}

/// Ask for a code (the same secret is reused for every new code). `{"already":true}`
/// means there is nothing to show a code for: this computer turned out to be signed
/// in or paired, or the platform recognised its secret.
pub fn start() -> String {
    run("start", "")
}

fn start_attempt(may_retry: bool) -> Value {
    let peer_id = hbb_common::config::Config::get_id();
    if peer_id.is_empty() {
        return unavailable();
    }
    let (device_uid, secret) = super::ensure_device_credential();
    if super::is_logged_in() || super::is_paired() {
        return json!({ "already": true });
    }
    let sent = client().and_then(|c| {
        Ok(c.post(device_url(PAIRINGS)?)
            .json(&json!({
                "deviceUid": device_uid,
                "peerId": peer_id,
                "deviceType": "DESKTOP",
                "hostname": super::api::device_hostname(),
                "osName": super::api::device_os_name(),
                "clientVersion": crate::VERSION,
                "secretHash": secret_hash(&secret),
                // Hashed by the platform, like at registration (WP-191).
                "installSecret": super::install_secret(),
            }))
            .send()?)
    });
    let reply = match sent {
        Ok(resp) => {
            let http = resp.status().as_u16();
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse().ok());
            start_reply(http, &resp.text().unwrap_or_default(), retry_after)
        }
        Err(e) => {
            log::debug!("workedin pairing start failed: {e}");
            return unavailable();
        }
    };
    if reply["error"] == "refused" {
        return recover_refused(reply, may_retry);
    }
    match (reply["pairingId"].as_str(), reply["expiresAt"].as_str()) {
        (Some(id), Some(at)) if already_expired(at, chrono::Utc::now()) => {
            recover_expired(id, reply.clone())
        }
        _ => reply,
    }
}

/// A code that's already over is the platform pointing at the pairing that added
/// this computer, whose accept never landed here: its status reads PAIRED and
/// finishes it. WAITING or CONFIRMING means it's a real code and this computer's
/// clock is off, so show it. Anything else would only ask for the same one again.
fn recover_expired(pairing_id: &str, reply: Value) -> Value {
    let polled = status_value(pairing_id);
    match polled["status"].as_str() {
        Some("PAIRED") => json!({ "already": true }),
        Some("WAITING") | Some("CONFIRMING") => reply,
        _ => unavailable(),
    }
}

/// A refused request may mean this secret is already a credential whose pairing is
/// gone (rows are deleted after a day). The device key settles it: accepted means
/// paired, 401 means forget it and ask again with a new one (once, so details the
/// platform really refuses show its message instead of looping).
fn recover_refused(reply: Value, may_retry: bool) -> Value {
    match super::api::device_key_probe() {
        Ok(200..=299) => {
            finish(&json!({ "companyName": super::paired_company() }));
            json!({ "already": true })
        }
        Ok(401) => {
            super::forget_pairing();
            if may_retry {
                start_attempt(false)
            } else {
                reply
            }
        }
        Ok(_) => reply,
        Err(e) => {
            log::debug!("workedin device key probe failed: {e}");
            unavailable()
        }
    }
}

/// Poll a pairing. Also finishes the pairing when it reads `PAIRED`, so an accept
/// whose reply got lost still lands.
pub fn status(pairing_id: &str) -> String {
    run("status", pairing_id)
}

fn status_value(pairing_id: &str) -> Value {
    let sent = client().and_then(|c| {
        Ok(c.get(device_url(&format!("{PAIRINGS}/{pairing_id}"))?)
            .header(DEVICE_KEY_HEADER, super::device_key())
            .send()?)
    });
    let reply = match sent {
        Ok(resp) => {
            let http = resp.status().as_u16();
            status_reply(http, &resp.text().unwrap_or_default())
        }
        Err(e) => {
            log::debug!("workedin pairing status failed: {e}");
            unavailable()
        }
    };
    if reply["status"] == "PAIRED" {
        finish(&reply);
    }
    reply
}

/// The person at the computer accepted. With `remote_only` they narrowed the
/// company's choice down to remote access (WP-289): it joins without protection.
/// The platform never lets that widen a remote-only choice into protection.
pub fn accept(pairing_id: &str, remote_only: bool) -> String {
    run(accept_action(remote_only), pairing_id)
}

/// The IPC step name for an accept: the remote-only choice travels in the name, so
/// the service makes the same request the UI would have (WP-289, WP-333).
fn accept_action(remote_only: bool) -> &'static str {
    if remote_only {
        "accept-remote-only"
    } else {
        "accept"
    }
}

fn accept_here(pairing_id: &str, remote_only: bool) -> String {
    let sent = client().and_then(|c| {
        Ok(c.post(device_url(&format!("{PAIRINGS}/{pairing_id}/accept"))?)
            .header(DEVICE_KEY_HEADER, super::device_key())
            .json(&json!({ "remoteOnly": remote_only }))
            .send()?)
    });
    let reply = match sent {
        Ok(resp) => {
            let http = resp.status().as_u16();
            accept_reply(http, &resp.text().unwrap_or_default())
        }
        Err(e) => {
            log::debug!("workedin pairing accept failed: {e}");
            unavailable()
        }
    };
    if reply["status"] == "PAIRED" {
        finish(&reply);
    }
    reply.to_string()
}

/// The person at the computer said no. Best-effort: the UI moves on to a new code
/// either way, and an unanswered pairing expires by itself.
pub fn decline(pairing_id: &str) {
    run("decline", pairing_id);
}

fn decline_here(pairing_id: &str) {
    let sent = client().and_then(|c| {
        Ok(c.post(device_url(&format!("{PAIRINGS}/{pairing_id}/decline"))?)
            .header(DEVICE_KEY_HEADER, super::device_key())
            .send()?)
    });
    if let Err(e) = sent {
        log::debug!("workedin pairing decline failed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_accept_keeps_the_remote_only_choice_through_the_service() {
        // WP-289 + WP-333: the service runs the accept, so the choice is in the step.
        assert_eq!(accept_action(false), "accept");
        assert_eq!(accept_action(true), "accept-remote-only");
        // A bad pairing id is refused before any request, either way.
        let refused = unavailable().to_string();
        assert_eq!(run_here("accept", "../x"), refused);
        assert_eq!(run_here("accept-remote-only", "../x"), refused);
    }

    #[test]
    fn secret_is_32_random_bytes_in_base64url_without_padding() {
        let (a, b) = (generate_secret(), generate_secret());
        assert_ne!(a, b);
        assert_eq!(URL_SAFE_NO_PAD.decode(&a).expect("base64url").len(), 32);
        assert_eq!(a.len(), 43); // no `=` padding
        assert!(a.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'));
    }

    #[test]
    fn secret_hash_is_lowercase_hex_sha256_of_the_string() {
        assert_eq!(
            secret_hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn only_a_readable_time_in_the_past_is_already_expired() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-10-31T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert!(already_expired("2026-10-31T11:59:59Z", now));
        assert!(already_expired("2026-10-31T11:59:59.123456Z", now));
        assert!(!already_expired("2026-10-31T12:10:00Z", now));
        assert!(!already_expired("", now));
        assert!(!already_expired("soon", now));
    }

    #[test]
    fn start_reply_gives_the_code_or_says_why_not() {
        let ok = start_reply(201, r#"{"pairingId":"p1","code":"4KF92Q","expiresAt":"2026-10-31T12:00:00Z"}"#, None);
        assert_eq!(ok["pairingId"], "p1");
        assert_eq!(ok["code"], "4KF92Q");
        assert_eq!(ok["expiresAt"], "2026-10-31T12:00:00Z");
        let limited = start_reply(429, "", Some(120));
        assert_eq!(limited["error"], "rate_limited");
        assert_eq!(limited["retryAfter"], 120);
        assert!(start_reply(429, "", None)["retryAfter"].is_null());
        let refused = start_reply(400, r#"{"message":"This computer already belongs to a company."}"#, None);
        assert_eq!(refused["error"], "refused");
        assert_eq!(refused["message"], "This computer already belongs to a company.");
        assert_eq!(start_reply(500, "", None)["error"], "unavailable");
        assert_eq!(start_reply(201, "not json", None)["error"], "unavailable");
        assert_eq!(start_reply(201, r#"{"pairingId":"p1","code":""}"#, None)["error"], "unavailable");
    }

    #[test]
    fn status_reply_reads_the_state_and_a_404_as_unknown() {
        let v = status_reply(200, r#"{"status":"CONFIRMING","companyName":"Walkthrough Dental","expiresAt":"x"}"#);
        assert_eq!(v["status"], "CONFIRMING");
        assert_eq!(v["companyName"], "Walkthrough Dental");
        assert_eq!(v["remoteOnly"], false);
        let v = status_reply(200, r#"{"status":"CONFIRMING","companyName":"Walkthrough Dental","remoteOnly":true}"#);
        assert_eq!(v["remoteOnly"], true);
        let v = status_reply(200, r#"{"status":"WAITING","companyName":null}"#);
        assert_eq!(v["status"], "WAITING");
        assert!(v["companyName"].is_null());
        assert_eq!(status_reply(404, "")["status"], "UNKNOWN");
        assert_eq!(status_reply(503, "")["error"], "unavailable");
        assert_eq!(status_reply(200, "{}")["error"], "unavailable");
    }

    #[test]
    fn accept_reply_pairs_or_carries_the_platforms_message() {
        let v = accept_reply(200, r#"{"status":"PAIRED","companyName":"Walkthrough Dental"}"#);
        assert_eq!(v["status"], "PAIRED");
        assert_eq!(v["companyName"], "Walkthrough Dental");
        let v = accept_reply(400, r#"{"message":"This code expired. Use the new code on the screen."}"#);
        assert_eq!(v["error"], "rejected");
        assert_eq!(v["message"], "This code expired. Use the new code on the screen.");
        assert_eq!(accept_reply(404, "")["error"], "rejected");
        assert!(accept_reply(404, "")["message"].is_null());
        assert_eq!(accept_reply(500, "")["error"], "unavailable");
    }
}
