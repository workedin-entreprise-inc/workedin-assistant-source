// Assessment delivery Outbox.
//
// Decouples "execute" from "deliver": the engine produces an immutable report and
// is done; the report is enqueued here (persisted to disk, keyed by assessmentUid)
// and a background drain — reusing the heartbeat cadence — uploads it with bounded
// retry. This buys offline mode + retries + idempotent at-least-once delivery
// without coupling the engine to HTTP.
//
// Delivery state is file-presence based (DeliveryState lives ONLY here, never in
// the immutable report): a present file is Pending/Queued; a successful upload
// removes it (Uploaded); exhausting retries removes it with a warning (Failed).
//
// Each entry records whose report it is, the credential it was queued under
// (`device:<company>` for a computer added with a code, `user:<id>` for a person),
// and is only ever sent with that credential: a report queued before pairing or
// unpairing, or by another person, is dropped rather than filed under someone else
// (WP-196).

use std::fs;
use std::path::PathBuf;

use hbb_common::config::Config;
use hbb_common::log;
use serde_json::Value;

/// Give up after this many failed upload attempts (a permanently-bad payload must
/// not retry forever). At the ~15s heartbeat cadence this is a few minutes.
const MAX_ATTEMPTS: u64 = 10;

/// On-disk queue directory under the app config dir.
fn outbox_dir() -> PathBuf {
    Config::path("workedin_assessments_outbox")
}

/// File name for an entry, derived from its (UUID) assessment uid. Non
/// `[A-Za-z0-9_-]` chars are stripped defensively so the uid can't escape the dir.
fn entry_path(assessment_uid: &str) -> PathBuf {
    let safe: String = assessment_uid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    outbox_dir().join(format!("{safe}.json"))
}

/// Enqueue an engine report for delivery. Persists an envelope `{attempts, report}`
/// keyed by the report's `assessment_uid`. Returns an error only if the report is
/// unparseable / missing its uid (a programming error, surfaced to the FFI caller).
pub fn enqueue(report_json: &str) -> hbb_common::ResultType<()> {
    if !super::SCANS_SUPPORTED {
        hbb_common::bail!("{}", super::SCANS_UNSUPPORTED);
    }
    let report: Value = serde_json::from_str(report_json)
        .map_err(|e| hbb_common::anyhow::anyhow!("invalid assessment json: {e}"))?;
    let uid = report["metadata"]["assessment_uid"].as_str().unwrap_or_default();
    if uid.is_empty() {
        hbb_common::bail!("assessment json missing metadata.assessment_uid");
    }

    let Some(owner) = current_owner() else {
        hbb_common::bail!("neither signed in nor added with a code; the report has no one to go to");
    };

    let dir = outbox_dir();
    fs::create_dir_all(&dir)?;
    let envelope = serde_json::json!({ "attempts": 0, "owner": owner, "report": report });
    fs::write(entry_path(uid), envelope.to_string())?;
    log::info!("assessment queued for upload: uid={uid}");
    Ok(())
}

/// Attempt to deliver every queued report once. Successful uploads are removed;
/// failures bump the attempt counter and are dropped once they exhaust
/// `MAX_ATTEMPTS`. Safe to call repeatedly (the heartbeat does, every ~15s). No-op
/// in a process that takes no scans (see `takes_scans`: not signed in, or the UI of
/// a paired computer, whose service scans it), or when the queue is empty.
pub fn drain() {
    if !super::takes_scans() {
        return;
    }
    let Some(owner) = current_owner() else {
        return;
    };
    let dir = outbox_dir();
    let Ok(entries) = fs::read_dir(&dir) else {
        return; // queue dir not created yet — nothing to do
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(env) = serde_json::from_str::<Value>(&raw) else {
            // Corrupt entry: drop it so it can't wedge the queue.
            let _ = fs::remove_file(&path);
            continue;
        };
        if env["owner"].as_str() != Some(owner.as_str()) {
            // Queued under another credential (or before entries recorded one).
            let _ = fs::remove_file(&path);
            log::warn!("assessment dropped, queued under another credential: {}", path.display());
            continue;
        }
        let attempts = env["attempts"].as_u64().unwrap_or(0);
        let report_str = env["report"].to_string();

        match super::api::upload_assessment(&report_str) {
            Ok(()) => {
                let _ = fs::remove_file(&path);
                log::info!("assessment uploaded: {}", path.display());
            }
            Err(e) => {
                let next = attempts + 1;
                if next >= MAX_ATTEMPTS {
                    let _ = fs::remove_file(&path);
                    log::warn!(
                        "assessment upload gave up after {next} attempts ({}): {e}",
                        path.display()
                    );
                } else {
                    let updated =
                        serde_json::json!({ "attempts": next, "owner": owner, "report": env["report"] });
                    let _ = fs::write(&path, updated.to_string());
                    log::debug!("assessment upload retry {next} failed: {e}");
                }
            }
        }
    }
}

/// Whose reports this process sends now; see `owner_of`.
fn current_owner() -> Option<String> {
    owner_of(
        super::is_paired(),
        &super::paired_company(),
        super::is_logged_in(),
        &super::user_id(),
    )
}

/// The credential a report goes with, as the uploads choose it (`api::Credential`):
/// a paired computer's key, else the signed-in person's session. Pure.
fn owner_of(paired: bool, company: &str, logged_in: bool, user_id: &str) -> Option<String> {
    if paired {
        Some(format!("device:{company}"))
    } else if logged_in && !user_id.is_empty() {
        Some(format!("user:{user_id}"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_goes_only_with_the_credential_it_was_queued_under() {
        let person = owner_of(false, "", true, "u-1");
        let computer = owner_of(true, "c-9", false, "");
        assert_eq!(person.as_deref(), Some("user:u-1"));
        assert_eq!(computer.as_deref(), Some("device:c-9"));
        // Paired since: the key, not the person who was signed in.
        assert_eq!(owner_of(true, "c-9", true, "u-1"), computer);
        assert_ne!(person, computer);
        // Another person, or another company.
        assert_ne!(owner_of(false, "", true, "u-2"), person);
        assert_ne!(owner_of(true, "c-8", false, ""), computer);
        // Neither signed in nor paired: no one to send it to.
        assert_eq!(owner_of(false, "", false, ""), None);
        assert_eq!(owner_of(false, "", true, ""), None);
    }
}
